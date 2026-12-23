// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <crypto/pkcs7.h>
#include <linux/base64.h>
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/dm-verity.h>
#include <linux/elf.h>
#include <linux/file.h>
#include <linux/fs_struct.h>
#include <linux/fsverity.h>
#include <linux/hugetlb.h>
#include <linux/init.h>
#include <linux/io_uring/cmd.h>
#include <linux/irrevia_boot_integrity.h>
#include <linux/irrevia_exec.h>
#include <linux/irrevia_root.h>
#include <linux/lsm_hooks.h>
#include <linux/major.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module_signature.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/user_namespace.h>

#include "manifest.h"
#include "permissions_grants.h"
#include "permissions_storage.h"
#include "roles.h"

struct irrevia_image {
	const struct irrevia_manifest_entry *entry;
	u8 digest[SHA384_DIGEST_SIZE];
	u8 signer_spki[SHA384_DIGEST_SIZE];
	u8 signature_tag[SHA384_DIGEST_SIZE];
	bool signer_tagged;
	bool signer_verified;
};

struct irrevia_exec_chain {
	refcount_t refs;
	unsigned int count;
	int admission;
	struct file *protected_file;
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	struct pid *broker_tgid;
#endif
	bool mutable_interpreter;
	struct irrevia_image images[MAX_BINFMT_INTERPRETER_DEPTH + 1];
};

struct irrevia_cred {
	struct user_namespace *scope;
	struct file *exec_origin;
	struct irrevia_exec_chain *chain;
	struct irrevia_image origin;
	struct irrevia_image image;
	struct irrevia_image principal;
	kuid_t uid;
	int module_admission;
	bool inherited;
	bool principal_build_trusted;
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	struct irrevia_grants *grants;
	kuid_t sandbox_uid;
	bool sandbox_uid_known;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	bool exec_locked_root;
#endif
};

static struct lsm_blob_sizes irrevia_blobs __ro_after_init = {
	.lbs_cred = sizeof(struct irrevia_cred),
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	.lbs_file = sizeof(u8),
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	.lbs_superblock = sizeof(struct irrevia_storage_super),
	.lbs_inode = sizeof(struct irrevia_storage_inode),
	.lbs_xattr_count = 1,
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	.lbs_task = sizeof(bool),
#endif
};

static const struct lsm_id irrevia_lsmid = {
	.name = "irrevia_app_permissions",
	.id = LSM_ID_IRREVIA_APP_PERMISSIONS,
};

static bool irrevia_enabled __ro_after_init;

static struct irrevia_cred *irrevia_cred(const struct cred *cred)
{
	return cred->security + irrevia_blobs.lbs_cred;
}

static void irrevia_cred_transfer(struct cred *new, const struct cred *old)
{
	struct irrevia_cred *dst = irrevia_cred(new);
	const struct irrevia_cred *src = irrevia_cred(old);

	*dst = *src;
	get_user_ns(dst->scope);
	dst->exec_origin = NULL;
	if (dst->chain)
		refcount_inc(&dst->chain->refs);
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	irrevia_grants_get(dst->grants);
#endif
}

static int irrevia_cred_prepare(struct cred *new, const struct cred *old,
			     gfp_t gfp)
{
	irrevia_cred_transfer(new, old);
	return 0;
}

static void irrevia_drop_exec_origin(struct irrevia_cred *blob)
{
	if (blob->exec_origin) {
		allow_write_access(blob->exec_origin);
		fput(blob->exec_origin);
		blob->exec_origin = NULL;
	}
}

static void irrevia_drop_chain(struct irrevia_cred *blob)
{
	struct irrevia_exec_chain *chain = blob->chain;

	if (chain && refcount_dec_and_test(&chain->refs)) {
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
		put_pid(chain->broker_tgid);
#endif
		if (chain->protected_file) {
			allow_write_access(chain->protected_file);
			fput(chain->protected_file);
		}
		kfree(chain);
	}
	blob->chain = NULL;
}

static void irrevia_cred_free(struct cred *cred)
{
	struct irrevia_cred *blob = irrevia_cred(cred);

	put_user_ns(blob->scope);
	irrevia_drop_exec_origin(blob);
	irrevia_drop_chain(blob);
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	irrevia_grants_put(blob->grants);
#endif
}

int irrevia_exec_manifest_hash(struct file *file, u8 *digest)
{
	struct sha384_ctx ctx;
	loff_t pos = 0, size = i_size_read(file_inode(file));
	u8 *buffer;
	int ret = 0;

	/* The exec write denial must cover hashing and code admission. */
	if (FMODE_FSNOTIFY_HSM(file->f_mode))
		return -EACCES;

	buffer = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buffer)
		return -ENOMEM;
	sha384_init(&ctx);
	while (pos < size) {
		ssize_t got;

		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		got = kernel_read(file, buffer, min_t(loff_t, PAGE_SIZE, size - pos),
				  &pos);
		if (got <= 0) {
			ret = got ?: -EIO;
			break;
		}
		sha384_update(&ctx, buffer, got);
		cond_resched();
	}
	if (!ret)
		sha384_final(&ctx, digest);
	kfree(buffer);
	return ret;
}

static int irrevia_read_exact(struct file *file, loff_t pos, void *data,
			       size_t len)
{
	while (len) {
		ssize_t got = kernel_read(file, data, len, &pos);

		if (got <= 0)
			return got ?: -EIO;
		data += got;
		len -= got;
	}
	return 0;
}

#define IRREVIA_PUBLISHER_SIG_MAX (64 * 1024)

static int irrevia_measure_signer(struct file *file, struct irrevia_image *image)
{
	void *signature __free(kvfree) = NULL;
	char marker[sizeof(MODULE_SIGNATURE_MARKER) - 1];
	char elf_magic[SELFMAG];
	struct module_signature info;
	loff_t end = i_size_read(file_inode(file)), signed_len;
	const void *spki;
	size_t spki_size;
	u32 sig_len;
	int ret;

	if (end < sizeof(marker))
		return 0;
	ret = irrevia_read_exact(file, 0, elf_magic, sizeof(elf_magic));
	if (ret || memcmp(elf_magic, ELFMAG, SELFMAG))
		return ret;
	end -= sizeof(marker);
	ret = irrevia_read_exact(file, end, marker, sizeof(marker));
	if (ret)
		return ret;
	if (memcmp(marker, MODULE_SIGNATURE_MARKER, sizeof(marker)))
		return 0;

	if (end <= sizeof(info))
		return -EBADMSG;
	ret = irrevia_read_exact(file, end - sizeof(info), &info, sizeof(info));
	if (ret)
		return ret;
	ret = mod_check_sig(&info, end, "Irrevia executable");
	if (ret)
		return ret;
	sig_len = be32_to_cpu(info.sig_len);
	if (!sig_len)
		return -EBADMSG;
	if (sig_len > IRREVIA_PUBLISHER_SIG_MAX)
		return -E2BIG;

	signed_len = end - sizeof(info) - sig_len;
	signature = kvmalloc(sig_len, GFP_KERNEL_ACCOUNT);
	if (!signature)
		return -ENOMEM;
	ret = irrevia_read_exact(file, signed_len, signature, sig_len);
	if (ret)
		return ret;
	ret = pkcs7_get_file_signer(signature, sig_len, image->entry ? file : NULL,
				    signed_len, &spki, &spki_size);
	if (ret)
		return ret;

	sha384(spki, spki_size, image->signer_spki);
	sha384(signature, sig_len, image->signature_tag);
	image->signer_tagged = true;
	image->signer_verified = image->entry != NULL;
	return 0;
}

const struct irrevia_manifest_entry *
irrevia_exec_manifest_lookup(struct file *file, const u8 *digest)
{
	const struct irrevia_manifest_entry *entry;
	struct path root __free(path_put) = {};
	struct path found __free(path_put) = {};
	char *buffer __free(kfree) = NULL;
	char *name;

	if (!irrevia_enabled || !userspace_init_fs)
		return NULL;

	buffer = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buffer)
		return NULL;
	get_fs_root(userspace_init_fs, &root);
	name = __d_path(&file->f_path, &root, buffer, PATH_MAX);
	if (IS_ERR_OR_NULL(name))
		return NULL;
	entry = irrevia_manifest_find(name, digest);
	if (!entry || vfs_path_lookup(root.dentry, root.mnt, name,
				     LOOKUP_FOLLOW | LOOKUP_NO_SYMLINKS | LOOKUP_NO_MAGICLINKS,
				     &found) ||
	    !path_equal(&file->f_path, &found))
		return NULL;
	return entry;
}

bool irrevia_exec_manifest_module(const struct irrevia_manifest_entry *entry)
{
	return entry && irrevia_manifest_purpose(entry) == IRREVIA_EXEC_MODULE;
}

static int irrevia_measure_image(struct file *file, struct irrevia_image *image)
{
	int ret;

	memset(image, 0, sizeof(*image));
	ret = irrevia_exec_manifest_hash(file, image->digest);
	if (ret)
		return ret;
	image->entry = irrevia_exec_manifest_lookup(file, image->digest);
	if (irrevia_exec_manifest_module(image->entry))
		image->entry = NULL;
	ret = irrevia_measure_signer(file, image);
	return image->entry ? ret : 0;
}

static int irrevia_bprm_creds_for_exec(struct linux_binprm *bprm)
{
	struct irrevia_cred *blob = irrevia_cred(bprm->cred);
	int ret;

#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	if (bprm->is_check && !irrevia_broker_ready())
		return -EACCES;
#endif
	if (bprm->is_check)
		return irrevia_measure_image(bprm->file, &blob->origin);
	irrevia_drop_chain(blob);
	ret = deny_write_access(bprm->file);
	if (ret)
		return ret;
	blob->exec_origin = get_file(bprm->file);
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	blob->exec_locked_root = irrevia_exec_on_locked_root(bprm->file);
#endif
	ret = irrevia_measure_image(bprm->file, &blob->origin);
	if (!ret && bprm->static_umh && !blob->origin.entry)
		ret = -EACCES;
	return ret;
}

static bool irrevia_immutable_code(struct file *file)
{
	const struct inode *inode = file_inode(file);

	if (fsverity_active(inode) || dm_verity_sb_is_authenticated(inode->i_sb))
		return true;
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	return irrevia_exec_on_locked_root(file);
#else
	return false;
#endif
}

static int irrevia_record_interpreter(struct linux_binprm *bprm, struct file *file)
{
	struct irrevia_cred *blob = irrevia_cred(bprm->cred);
	struct irrevia_exec_chain *chain = blob->chain;
	struct irrevia_image *image;
	bool admitted;
	int ret;

	if (!chain) {
		chain = kzalloc_obj(*chain, GFP_KERNEL_ACCOUNT);
		if (!chain)
			return -ENOMEM;
		refcount_set(&chain->refs, 1);
		blob->chain = chain;
	}
	if (chain->count >= ARRAY_SIZE(chain->images))
		return -ELOOP;
	image = &chain->images[chain->count];
	ret = irrevia_measure_image(file, image);
	if (ret)
		return ret;
	admitted = image->entry &&
		   (irrevia_manifest_purpose(image->entry) == IRREVIA_EXEC_CODE ||
		    irrevia_manifest_purpose(image->entry) == IRREVIA_EXEC_HELPER);
	if (bprm->static_umh && !admitted)
		return -EACCES;
	chain->count++;
	if (!irrevia_immutable_code(file))
		chain->mutable_interpreter = true;

	if (blob->origin.entry && !chain->admission &&
	    (irrevia_manifest_purpose(blob->origin.entry) != IRREVIA_EXEC_BROKER ||
	     bprm->cred->user_ns == &init_user_ns)) {
		if (!admitted)
			chain->admission = -EACCES;
		else
			chain->admission = security_kernel_module_admission(file, false);
	}
	return 0;
}

static int irrevia_bprm_check_security(struct linux_binprm *bprm)
{
	const struct irrevia_cred *blob = irrevia_cred(bprm->cred);

	if (blob->exec_origin == bprm->file)
		return 0;
	return irrevia_record_interpreter(bprm, bprm->file);
}

static bool irrevia_system_scope(const struct irrevia_cred *blob)
{
	return blob->chain && blob->chain->protected_file;
}

static bool irrevia_uid_scoped(const struct cred *cred)
{
	const struct irrevia_cred *blob = irrevia_cred(cred);

	return blob->scope &&
	       !(cred->user_ns == &init_user_ns && irrevia_system_scope(blob));
}

#ifdef CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES
bool irrevia_cred_has_host_role(const struct cred *cred)
{
	return irrevia_enabled && cred->user_ns == &init_user_ns &&
	       irrevia_system_scope(irrevia_cred(cred));
}

static bool irrevia_cred_has_role_flag(const struct cred *cred, u8 flag)
{
	const struct irrevia_manifest_entry *entry;

	if (!irrevia_cred_has_host_role(cred) ||
	    !uid_eq(cred->euid, GLOBAL_ROOT_UID))
		return false;
	entry = irrevia_cred(cred)->image.entry;
	return entry && (entry->purpose & flag);
}

#ifdef CONFIG_SECURITY_IRREVIA_HOST_DATA_INTEGRITY
bool irrevia_cred_reads_untrusted(const struct cred *cred)
{
	return irrevia_cred_has_role_flag(cred, IRREVIA_EXEC_HOST_DATA_READER);
}
#endif

bool irrevia_cred_loads_bpf(const struct cred *cred)
{
	return irrevia_cred_has_role_flag(cred, IRREVIA_EXEC_BPF_LOADER);
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
struct irrevia_grants *irrevia_cred_grants(const struct cred *cred)
{
	struct irrevia_grants *grants;

	if (!irrevia_enabled)
		return NULL;
	grants = irrevia_cred(cred)->grants;
	return irrevia_grants_match(grants, cred) ? grants : NULL;
}

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
int irrevia_report_current_image(const struct cred *cred, u8 *digest)
{
	const struct irrevia_cred *blob = irrevia_cred(cred);

	static_assert(SHA384_DIGEST_SIZE == IRREVIA_INTEGRITY_IMAGE_ID_LEN);
	if (!blob->scope)
		return -ENODATA;
	memcpy(digest, blob->image.digest, SHA384_DIGEST_SIZE);
	return 0;
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
struct irrevia_storage_super *irrevia_storage_super(const struct super_block *sb)
{
	return sb->s_security + irrevia_blobs.lbs_superblock;
}

struct irrevia_storage_inode *irrevia_storage_inode(const struct inode *inode)
{
	return inode->i_security + irrevia_blobs.lbs_inode;
}

bool irrevia_storage_owner(const struct cred *cred, struct irrevia_storage_owner *owner)
{
	const struct irrevia_cred *blob = irrevia_cred(cred);
	const struct irrevia_manifest_entry *entry = blob->principal.entry;
	struct irrevia_grants *grants = irrevia_cred_grants(cred);

	if (!grants)
		return false;
	if (irrevia_storage_get_bound_owner(grants, owner))
		return true;
	if (irrevia_storage_automatic_scope(cred)) {
		irrevia_storage_instance_owner(grants, owner);
		return true;
	}
	if (cred->user_ns != &init_user_ns || blob->scope != &init_user_ns ||
	    !uid_eq(blob->uid, cred->euid))
		return false;

	memset(owner, 0, sizeof(*owner));
	owner->uid = cpu_to_le32(__kuid_val(blob->uid));
	if (entry) {
		owner->kind = IRREVIA_STORAGE_OWNER_MANIFEST;
		memcpy(owner->principal, entry->principal, SHA256_DIGEST_SIZE);
	} else {
		owner->kind = IRREVIA_STORAGE_OWNER_ARTIFACT;
		memcpy(owner->principal, blob->principal.digest, SHA384_DIGEST_SIZE);
	}
	return true;
}

static unsigned int irrevia_storage_mmap_access(unsigned long prot, bool shared)
{
	unsigned int access = prot & (PROT_READ | PROT_WRITE | PROT_EXEC) ? IRREVIA_FILE_READ : 0;

	if (shared && (prot & PROT_WRITE))
		access |= IRREVIA_FILE_WRITE;
	return access;
}
#endif

static int irrevia_require_grant(const struct cred *cred, unsigned int permission)
{
	struct irrevia_grants *grants = irrevia_cred_grants(cred);
	int ret = irrevia_grants_check(grants, permission);

	if (ret)
		irrevia_broker_report_native(grants, permission);
	return ret;
}

static bool irrevia_ambient_grant(const struct cred *cred, unsigned int permission)
{
	if (irrevia_cred_has_host_role(cred))
		return true;
	return irrevia_broker_server_profile() &&
	       (permission == IRREVIA_PERMISSION_CAMERA || permission == IRREVIA_PERMISSION_MICROPHONE);
}

static int irrevia_check_grant(unsigned int permission)
{
	const struct cred *cred = current_cred();

	return irrevia_ambient_grant(cred, permission) ? 0 : irrevia_require_grant(cred, permission);
}

static int irrevia_check_grant_sleepable(unsigned int permission)
{
	const struct cred *cred = current_cred();

	if (irrevia_ambient_grant(cred, permission))
		return 0;
	return irrevia_broker_wait_native(irrevia_cred_grants(cred), permission);
}

bool irrevia_cred_kvm_eligible(const struct cred *cred)
{
	const struct irrevia_cred *blob = irrevia_cred(cred);

	/* The effective principal cannot vouch for a different executable. */
	return irrevia_enabled && blob->origin.entry && blob->image.entry;
}

static int irrevia_kvm_use(void)
{
	const struct cred *cred = current_cred();

	if (!irrevia_cred_kvm_eligible(cred))
		return -EACCES;
	return irrevia_require_grant(cred, IRREVIA_PERMISSION_KVM);
}

static int irrevia_file_open(struct file *file)
{
	const struct cred *cred = current_cred();
	struct inode *inode = file_inode(file);

	/* misc_open holds its registration mutex. Resolve consent before it. */
	if (IS_ENABLED(CONFIG_KVM) && S_ISCHR(inode->i_mode) &&
	    inode->i_rdev == MKDEV(MISC_MAJOR, KVM_MINOR)) {
		if (!irrevia_cred_kvm_eligible(cred))
			return -EACCES;
		return irrevia_broker_wait_native(irrevia_cred_grants(cred), IRREVIA_PERMISSION_KVM);
	}
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	return irrevia_storage_open(file);
#else
	return 0;
#endif
}

static u8 *irrevia_file_capture(const struct file *file)
{
	return file->f_security + irrevia_blobs.lbs_file;
}

static int irrevia_file_capture_open(struct file *file, enum lsm_capture_device device)
{
	unsigned int permission;
	int ret;

	switch (device) {
	case LSM_CAPTURE_VIDEO:
		permission = IRREVIA_PERMISSION_CAMERA;
		break;
	case LSM_CAPTURE_AUDIO:
		permission = IRREVIA_PERMISSION_MICROPHONE;
		break;
	default:
		return -EINVAL;
	}
	ret = irrevia_check_grant_sleepable(permission);
	if (!ret)
		*irrevia_file_capture(file) = permission;
	return ret;
}

static int irrevia_file_capture_use(struct file *file)
{
	u8 permission = *irrevia_file_capture(file);

	return permission ? irrevia_check_grant(permission) : 0;
}

static int irrevia_file_capture_export(struct file *source, struct file *buffer)
{
	u8 permission = *irrevia_file_capture(source);
	int ret;

	if (!permission)
		return 0;
	ret = irrevia_check_grant(permission);
	if (!ret)
		*irrevia_file_capture(buffer) = permission;
	return ret;
}

static int irrevia_file_permission(struct file *file, int mask)
{
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	unsigned int access = mask & (MAY_READ | MAY_EXEC) ? IRREVIA_FILE_READ : 0;
	int ret;

	if (mask & (MAY_WRITE | MAY_APPEND))
		access |= IRREVIA_FILE_WRITE;
	ret = irrevia_storage_file_access(file, access);
	if (ret)
		return ret;
#endif
	return irrevia_file_capture_use(file);
}

static int irrevia_file_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	int ret = irrevia_storage_ioctl(file);

	if (ret)
		return ret;
#endif
	return irrevia_file_capture_use(file);
}

static int irrevia_file_receive(struct file *file)
{
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	int ret = irrevia_storage_receive(file);

	if (ret)
		return ret;
#endif
	return irrevia_file_capture_use(file);
}

static int irrevia_userns_create(const struct cred *cred)
{
	return irrevia_check_grant_sleepable(IRREVIA_PERMISSION_USER_NAMESPACE);
}

static kuid_t irrevia_permission_account(const struct cred *cred)
{
	const struct irrevia_cred *blob = irrevia_cred(cred);

	return blob->sandbox_uid_known ? blob->sandbox_uid : cred->euid;
}

static int irrevia_replace_grants(const struct cred *cred, struct irrevia_cred *blob)
{
	struct irrevia_grants *replacement;

	replacement = irrevia_grants_alloc(cred, irrevia_permission_account(cred));
	if (!replacement)
		return -ENOMEM;
	irrevia_grants_put(blob->grants);
	blob->grants = replacement;
	return 0;
}

static int irrevia_userns_cred(struct cred *cred)
{
	struct irrevia_cred *blob = irrevia_cred(cred);
	const struct cred *previous = current_real_cred();

	if (cred->user_ns == &init_user_ns) {
		blob->sandbox_uid_known = false;
	} else if (previous->user_ns == &init_user_ns) {
		/* Record the real host user before any subordinate UID changes. */
		blob->sandbox_uid = previous->uid;
		blob->sandbox_uid_known = uid_valid(blob->sandbox_uid) &&
			__kuid_val(blob->sandbox_uid) >= CONFIG_IRREVIA_FIRST_REGULAR_UID;
	}
	return blob->grants ? irrevia_replace_grants(cred, blob) : 0;
}

static bool irrevia_memory_backed(struct file *file)
{
	return !file || shmem_file(file) || is_file_hugepages(file);
}

static bool irrevia_system_wx_exception(const struct irrevia_cred *blob, struct file *file)
{
	return irrevia_cred_has_host_role(current_cred()) && !blob->inherited &&
	       blob->image.entry && irrevia_memory_backed(file) &&
	       irrevia_broker_system_wx_allowed(blob->image.digest);
}

#ifdef CONFIG_IO_URING
static int irrevia_uring_sqpoll(void)
{
	/* The shared submission ring does not carry the submitting app's identity. */
	return -EACCES;
}

static int irrevia_uring_override_creds(const struct cred *new)
{
	const struct cred *cred = current_cred();
	const struct irrevia_grants *grants = irrevia_cred_grants(cred);

	if (cred == new || (grants && irrevia_cred_grants(new) == grants))
		return 0;
	return -EACCES;
}

static int irrevia_uring_cmd(struct io_uring_cmd *cmd)
{
	return irrevia_file_ioctl(cmd->file, 0, 0);
}
#endif

static bool irrevia_same_app(const struct irrevia_cred *blob, const struct cred *old)
{
	const struct irrevia_cred *previous = irrevia_cred(old);

	return irrevia_uid_scoped(old) && !irrevia_system_scope(blob) &&
	       uid_eq(blob->uid, previous->uid) &&
	       blob->principal.entry == previous->principal.entry &&
	       !memcmp(blob->principal.digest, previous->principal.digest, SHA384_DIGEST_SIZE);
}

static int irrevia_exec_grants(const struct cred *cred, struct irrevia_cred *blob,
			      const struct cred *old)
{
	/* Keep the scoped owner and rules when the same app replaces its image. */
	if ((blob->inherited || irrevia_same_app(blob, old)) &&
	    irrevia_grants_match(blob->grants, cred))
		return 0;
	return irrevia_replace_grants(cred, blob);
}

static int irrevia_grant_identity(const struct cred *cred, char *value, size_t capacity)
{
	struct irrevia_grants *grants = irrevia_cred_grants(cred);
	u64 instance, generation;
	int len;

	if (!grants)
		return 0;
	irrevia_grants_identity(grants, &instance, &generation);
	len = scnprintf(value, capacity,
			 " grant_instance=%llu grant_generation=%llu policy_generation=%llu grant_uid=%u grant_userns=%u",
			 instance, generation, irrevia_broker_generation(),
			 __kuid_val(cred->euid), cred->user_ns->ns.inum);
	len += scnprintf(value + len, capacity - len, " grant_initial_userns=%u",
			 cred->user_ns == &init_user_ns);
	if (irrevia_cred(cred)->sandbox_uid_known)
		len += scnprintf(value + len, capacity - len, " sandbox_uid=%u",
				 __kuid_val(irrevia_permission_account(cred)));
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	{
		struct irrevia_storage_owner owner;

		if (irrevia_storage_get_bound_owner(grants, &owner))
			len += scnprintf(value + len, capacity - len,
					 " bound_app=%*phN bound_scope=%*phN",
					 IRREVIA_STORAGE_APP_ID_LEN, owner.principal,
					 IRREVIA_STORAGE_SCOPE_ID_LEN, owner.scope_id);
	}
#endif
	return len;
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
static bool *irrevia_broker_launch(const struct task_struct *task)
{
	return task->security + irrevia_blobs.lbs_task;
}

static int irrevia_broker_task_alloc(struct task_struct *task, u64 clone_flags)
{
	if (!(clone_flags & (CLONE_PARENT | CLONE_THREAD)) &&
	    task_tgid_nr(current) == 1 && irrevia_cred_has_host_role(current_real_cred()))
		*irrevia_broker_launch(task) = true;
	return 0;
}

bool irrevia_broker_cred_matches(const struct cred *cred, struct pid *pid,
				 const struct cred *owner)
{
	const struct irrevia_exec_chain *chain;

	if (!irrevia_cred_has_host_role(cred) || !uid_eq(cred->euid, GLOBAL_ROOT_UID))
		return false;

	chain = irrevia_cred(cred)->chain;
	return chain->broker_tgid == pid && (!owner || chain == irrevia_cred(owner)->chain);
}

static bool irrevia_qualify_broker(const struct linux_binprm *bprm,
				  const struct irrevia_cred *blob)
{
	const struct cred *old = current_cred();
	const struct irrevia_manifest_entry *parent_image = irrevia_cred(old)->image.entry;

	return *irrevia_broker_launch(current) && irrevia_cred_has_host_role(old) &&
	       parent_image && irrevia_manifest_purpose(parent_image) == IRREVIA_EXEC_INIT &&
	       uid_eq(bprm->cred->euid, GLOBAL_ROOT_UID) &&
	       uid_eq(bprm->cred->fsuid, GLOBAL_ROOT_UID) &&
	       task_no_new_privs(current) && blob->exec_locked_root &&
	       !strcmp(irrevia_manifest_path(blob->origin.entry), "/permissionsd") &&
	       irrevia_exec_on_locked_root(bprm->file);
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES
static bool irrevia_needs_system_scope(const struct cred *cred)
{
	return cred->user_ns == &init_user_ns &&
	       (uid_eq(cred->uid, GLOBAL_ROOT_UID) || uid_eq(cred->euid, GLOBAL_ROOT_UID) ||
		uid_eq(cred->suid, GLOBAL_ROOT_UID) || uid_eq(cred->fsuid, GLOBAL_ROOT_UID) ||
		cap_raised(cred->cap_permitted, CAP_MAC_ADMIN));
}

static int irrevia_qualify_system_role(struct linux_binprm *bprm,
				      struct irrevia_cred *blob)
{
	const struct irrevia_manifest_entry *entry = blob->origin.entry;
	struct irrevia_exec_chain *chain = blob->chain;
	enum irrevia_exec_purpose purpose = irrevia_manifest_purpose(entry);
	bool pid1 = task_tgid_nr(current) == 1;
	bool broker = IS_ENABLED(CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER) &&
		      purpose == IRREVIA_EXEC_BROKER;
	bool required;
	int ret;

	/* Host roles start in the initial user namespace. */
	if (bprm->cred->user_ns != &init_user_ns)
		return pid1 ? -EACCES : 0;

	required = pid1 || broker || irrevia_needs_system_scope(bprm->cred);
	if (!blob->principal_build_trusted || blob->inherited ||
	    blob->scope != &init_user_ns ||
	    __kuid_val(bprm->cred->euid) >= CONFIG_IRREVIA_FIRST_REGULAR_UID ||
	    blob->exec_origin != bprm->file || memcmp(bprm->buf, ELFMAG, SELFMAG) ||
	    (chain && chain->mutable_interpreter))
		return required ? -EACCES : 0;
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	if (broker && !irrevia_qualify_broker(bprm, blob))
		return -EACCES;
#endif
	if (!broker && (pid1 ? purpose != IRREVIA_EXEC_INIT :
			(purpose != IRREVIA_EXEC_SYSTEM && purpose != IRREVIA_EXEC_HELPER)))
		return required ? -EACCES : 0;
	if ((pid1 || broker) && !irrevia_root_exec_allowed(bprm->file, pid1))
		return -EACCES;

	ret = irrevia_host_integrity_check_exec(bprm);
	if (ret)
		return ret;

	if (!chain) {
		chain = kzalloc_obj(*chain, GFP_KERNEL_ACCOUNT);
		if (!chain)
			return -ENOMEM;
		refcount_set(&chain->refs, 1);
		blob->chain = chain;
	}
	chain->protected_file = blob->exec_origin;
	blob->exec_origin = NULL;
	bprm->force_secureexec = true;
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	if (broker) {
		chain->broker_tgid = get_pid(task_tgid(current));
		mm_flags_set(MMF_HAS_MDWE, bprm->mm);
		mm_flags_clear(MMF_HAS_MDWE_NO_INHERIT, bprm->mm);
	}
#endif
	return 0;
}

static int irrevia_check_system_credentials(const struct cred *new, const struct cred *old)
{
	if (irrevia_needs_system_scope(new) && !irrevia_system_scope(irrevia_cred(old)))
		return -EACCES;
	return 0;
}

static int irrevia_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	struct irrevia_cred *blob = irrevia_cred(new);
#endif
	int ret = irrevia_check_system_credentials(new, old);

	if (ret)
		return ret;
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	/* A sandbox UID change keeps its account but starts an empty instance. */
	if (blob->sandbox_uid_known && blob->grants && !uid_eq(new->euid, old->euid))
		return irrevia_replace_grants(new, blob);
#endif
	return 0;
}

static int irrevia_capset(struct cred *new, const struct cred *old,
			  const kernel_cap_t *effective, const kernel_cap_t *inheritable,
			  const kernel_cap_t *permitted)
{
	return irrevia_check_system_credentials(new, old);
}

static int irrevia_code_mmap(struct file *file, unsigned long reqprot,
			     unsigned long prot, unsigned long flags)
{
	const struct irrevia_cred *blob = irrevia_cred(current_cred());
	struct irrevia_image image;
	unsigned int i;
	int ret;

#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	if (file) {
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
		ret = irrevia_storage_file_access(file, irrevia_storage_mmap_access(prot,
								 flags & MAP_SHARED));
		if (ret)
			return ret;
#endif
		ret = irrevia_file_capture_use(file);
		if (ret)
			return ret;
	}
#endif
	if (!(prot & PROT_EXEC))
		return 0;
	if (!irrevia_system_scope(blob)) {
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
		if ((prot & PROT_WRITE) || (flags & MAP_ANONYMOUS) || irrevia_memory_backed(file))
			return irrevia_check_grant(IRREVIA_PERMISSION_EXEC_MEMORY);
#endif
		return 0;
	}
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	if (irrevia_system_wx_exception(blob, file))
		return 0;
#endif
	if (!file || (prot & PROT_WRITE))
		return -EACCES;
	if (file == blob->chain->protected_file)
		return 0;
	if (!irrevia_immutable_code(file))
		return -EACCES;
	ret = irrevia_measure_image(file, &image);
	if (ret)
		return ret;
	if (!image.entry)
		return -EACCES;
	if (irrevia_manifest_purpose(image.entry) == IRREVIA_EXEC_CODE)
		return security_kernel_module_admission(file, false);
	for (i = 0; i < blob->chain->count; i++) {
		if (image.entry == blob->chain->images[i].entry)
			return security_kernel_module_admission(file, false);
	}
	return -EACCES;
}

static int irrevia_code_mprotect(struct vm_area_struct *vma, unsigned long reqprot,
				 unsigned long prot)
{
	const struct irrevia_cred *blob = irrevia_cred(current_cred());
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	vm_flags_t added = calc_vm_prot_bits(prot, 0) & VM_ACCESS_FLAGS & ~vma->vm_flags;

	if (vma->vm_file && added) {
		int ret = irrevia_file_capture_use(vma->vm_file);

		if (ret)
			return ret;
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
		ret = irrevia_storage_file_access(vma->vm_file,
			irrevia_storage_mmap_access(prot, vma->vm_flags & VM_SHARED));
		if (ret)
			return ret;
#endif
	}
#endif

	if (!(prot & PROT_EXEC))
		return 0;
	if (!irrevia_system_scope(blob)) {
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
		if ((added & (VM_EXEC | VM_WRITE)) &&
		    ((prot & PROT_WRITE) || vma->anon_vma || irrevia_memory_backed(vma->vm_file)))
			return irrevia_check_grant(IRREVIA_PERMISSION_EXEC_MEMORY);
#endif
		return 0;
	}
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	if (irrevia_system_wx_exception(blob, vma->vm_file))
		return 0;
#endif
	if (!vma->vm_file || vma->anon_vma || (prot & PROT_WRITE))
		return -EACCES;
	if (!(vma->vm_flags & VM_EXEC) && vma->vm_file != blob->chain->protected_file)
		return -EACCES;
	return 0;
}
#endif

static bool irrevia_init_bootstrap(const struct linux_binprm *bprm,
				    const struct irrevia_cred *blob)
{
	const struct super_block *sb = file_inode(bprm->file)->i_sb;

	/* This image must load policy before any later privileged execution. */
	return irrevia_boot_integrity_active() && task_tgid_nr(current) == 1 &&
	       !current->mm && !blob->chain &&
	       blob->exec_origin == bprm->file && !memcmp(bprm->buf, ELFMAG, SELFMAG) &&
	       (sb->s_type == &rootfs_fs_type || dm_verity_sb_is_authenticated(sb));
}

static int irrevia_bprm_creds_from_file(struct linux_binprm *bprm,
				       const struct file *file)
{
	struct irrevia_cred *blob = irrevia_cred(bprm->cred);
	const struct cred *old = current_cred();
	const struct irrevia_manifest_entry *entry = blob->origin.entry;
	enum irrevia_exec_purpose purpose = irrevia_manifest_purpose(entry);
	bool sandbox_broker = bprm->cred->user_ns != &init_user_ns &&
			      purpose == IRREVIA_EXEC_BROKER;
	int ret;

	if (blob->exec_origin == bprm->file) {
		blob->image = blob->origin;
	} else {
		ret = irrevia_measure_image(bprm->file, &blob->image);
		if (ret)
			return ret;
	}

	/* A system executable started at a regular UID also has an app scope. */
	blob->inherited = (purpose == IRREVIA_EXEC_SYSTEM || purpose == IRREVIA_EXEC_HELPER) &&
			  irrevia_uid_scoped(old);
	if (!blob->inherited) {
		blob->principal = blob->origin;
		if (entry && (purpose == IRREVIA_EXEC_CODE ||
			      sandbox_broker ||
			      (purpose == IRREVIA_EXEC_INIT &&
			       task_tgid_nr(current) != 1)))
			blob->principal.entry = NULL;
		blob->uid = bprm->cred->euid;
		if (blob->scope != bprm->cred->user_ns) {
			put_user_ns(blob->scope);
			blob->scope = get_user_ns(bprm->cred->user_ns);
		}
	}
	blob->module_admission = -ENODATA;
	if (entry && purpose != IRREVIA_EXEC_CODE && !sandbox_broker) {
		if (blob->chain && blob->chain->admission)
			blob->module_admission = blob->chain->admission;
		else {
			bool bootstrap = IS_ENABLED(CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES) &&
					 purpose == IRREVIA_EXEC_INIT &&
					 irrevia_init_bootstrap(bprm, blob);

			ret = security_kernel_module_admission(blob->exec_origin, bootstrap);
			blob->module_admission = ret;
		}
	}
	if (!blob->inherited)
		blob->principal_build_trusted = blob->principal.entry && !blob->module_admission;
#ifdef CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES
	ret = irrevia_qualify_system_role(bprm, blob);
	if (ret)
		return ret;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	if (!irrevia_system_scope(blob) && !irrevia_broker_ready())
		return -EACCES;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	ret = irrevia_exec_grants(bprm->cred, blob, old);
	if (ret)
		return ret;
#endif
	irrevia_drop_exec_origin(blob);
	return 0;
}

int irrevia_cred_identity(const struct cred *cred, bool pid1, int ptrace_observed,
			  char **identity)
{
	const struct irrevia_cred *blob = irrevia_cred(cred);
	const struct irrevia_manifest_entry *principal = blob->principal.entry;
	const char *path = NULL;
	unsigned int uid = __kuid_val(cred->euid);
	size_t capacity = 2048, path_len = 0, encoded_len = 0;
	bool system = irrevia_system_scope(blob) && cred->user_ns == &init_user_ns;
	char *value __free(kfree) = NULL;
	int len;

	if (!blob->scope)
		return -EOPNOTSUPP;
	if (blob->principal_build_trusted && uid) {
		path = irrevia_manifest_path(principal);
		path_len = strlen(path);
		encoded_len = BASE64_CHARS(path_len);
		capacity += encoded_len;
	}
	value = kmalloc(capacity, GFP_KERNEL_ACCOUNT);
	if (!value)
		return -ENOMEM;

	len = scnprintf(value, capacity,
			"%s:%*phN uid=%u userns=%u image=sha384:%*phN purpose=%u inherited=%u",
			principal ? "manifest" : "sha384",
			principal ? SHA256_DIGEST_SIZE : SHA384_DIGEST_SIZE,
			principal ? principal->principal : blob->principal.digest,
			__kuid_val(blob->uid), blob->scope->ns.inum,
			SHA384_DIGEST_SIZE, blob->image.digest,
			irrevia_manifest_purpose(blob->image.entry), blob->inherited);
	len += scnprintf(value + len, capacity - len,
			 " module_admission=%d interpreters=%u", blob->module_admission,
			 blob->chain ? blob->chain->count : 0);
	len += scnprintf(value + len, capacity - len,
			 " build_trusted=%u system_scope=%u pid1_qualified=%u",
			 blob->principal_build_trusted, system, pid1 && system);
	len += scnprintf(value + len, capacity - len, " image_manifest=%u",
			 blob->origin.entry && blob->image.entry);
	len += scnprintf(value + len, capacity - len, " principal_image=sha384:%*phN",
			 SHA384_DIGEST_SIZE, blob->principal.digest);
	if (blob->principal.signer_verified)
		len += scnprintf(value + len, capacity - len, " principal_signer=sha384:%*phN",
				 SHA384_DIGEST_SIZE, blob->principal.signer_spki);
	if (blob->image.signer_verified)
		len += scnprintf(value + len, capacity - len, " image_signer=sha384:%*phN",
				 SHA384_DIGEST_SIZE, blob->image.signer_spki);
	if (blob->principal.signer_tagged)
		len += scnprintf(value + len, capacity - len,
				 " principal_publisher=sha384:%*phN principal_trailer=sha384:%*phN",
				 SHA384_DIGEST_SIZE, blob->principal.signer_spki,
				 SHA384_DIGEST_SIZE, blob->principal.signature_tag);
	if (blob->image.signer_tagged)
		len += scnprintf(value + len, capacity - len,
				 " image_publisher=sha384:%*phN image_trailer=sha384:%*phN",
				 SHA384_DIGEST_SIZE, blob->image.signer_spki,
				 SHA384_DIGEST_SIZE, blob->image.signature_tag);
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	len += irrevia_grant_identity(cred, value + len, capacity - len);
#endif
	if (ptrace_observed >= 0)
		len += scnprintf(value + len, capacity - len, " ptrace_observed=%d",
				 ptrace_observed);
	if (path) {
		len += scnprintf(value + len, capacity - len, " id=ID:0:%u:", uid);
		/* base64_encode() writes the whole suffix without a terminator. */
		if (encoded_len >= capacity - len)
			return -EOVERFLOW;
		len += base64_encode((const u8 *)path, path_len, value + len, false,
				     BASE64_URLSAFE);
		value[len] = '\0';
	} else if (blob->principal_build_trusted && system && !uid) {
		len += scnprintf(value + len, capacity - len, " id=ID:0");
	}

	*identity = no_free_ptr(value);
	return len + 1;
}

static int irrevia_getselfattr(unsigned int attr, struct lsm_ctx __user *ctx,
			       u32 *size, u32 flags)
{
	char *value;
	int len, ret;

	if (attr != LSM_ATTR_CURRENT)
		return -EOPNOTSUPP;
	len = irrevia_cred_identity(current_cred(), task_tgid_nr(current) == 1, -1,
				    &value);
	if (len < 0)
		return len;
	ret = lsm_fill_user_ctx(ctx, size, value, len, irrevia_lsmid.id, 0);
	kfree(value);
	return ret ?: 1;
}

static struct security_hook_list irrevia_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(cred_prepare, irrevia_cred_prepare),
	LSM_HOOK_INIT(cred_transfer, irrevia_cred_transfer),
	LSM_HOOK_INIT(cred_free, irrevia_cred_free),
	LSM_HOOK_INIT(bprm_creds_for_exec, irrevia_bprm_creds_for_exec),
	LSM_HOOK_INIT(bprm_check_security, irrevia_bprm_check_security),
	LSM_HOOK_INIT(bprm_check_interp, irrevia_record_interpreter),
	LSM_HOOK_INIT(bprm_creds_from_file, irrevia_bprm_creds_from_file),
	LSM_HOOK_INIT(getselfattr, irrevia_getselfattr),
#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
	LSM_HOOK_INIT(task_alloc, irrevia_broker_task_alloc),
#endif
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	LSM_HOOK_INIT(file_capture_open, irrevia_file_capture_open),
	LSM_HOOK_INIT(kvm_use, irrevia_kvm_use),
	LSM_HOOK_INIT(file_open, irrevia_file_open),
	LSM_HOOK_INIT(file_capture_export, irrevia_file_capture_export),
	LSM_HOOK_INIT(file_capture_use, irrevia_file_capture_use),
	LSM_HOOK_INIT(file_permission, irrevia_file_permission),
	LSM_HOOK_INIT(file_ioctl, irrevia_file_ioctl),
	LSM_HOOK_INIT(file_ioctl_compat, irrevia_file_ioctl),
	LSM_HOOK_INIT(file_receive, irrevia_file_receive),
	LSM_HOOK_INIT(userns_create, irrevia_userns_create),
	LSM_HOOK_INIT(userns_cred, irrevia_userns_cred),
#ifdef CONFIG_IO_URING
	LSM_HOOK_INIT(uring_sqpoll, irrevia_uring_sqpoll),
	LSM_HOOK_INIT(uring_override_creds, irrevia_uring_override_creds),
	LSM_HOOK_INIT(uring_cmd, irrevia_uring_cmd),
#endif
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	LSM_HOOK_INIT(sb_free_security, irrevia_storage_free_super),
	LSM_HOOK_INIT(inode_alloc_security, irrevia_storage_alloc_inode),
	LSM_HOOK_INIT(inode_init_security, irrevia_storage_init_inode),
	LSM_HOOK_INIT(inode_create, irrevia_storage_create),
	LSM_HOOK_INIT(inode_mkdir, irrevia_storage_create),
	LSM_HOOK_INIT(inode_mknod, irrevia_storage_inode_mknod),
	LSM_HOOK_INIT(inode_symlink, irrevia_storage_symlink),
	LSM_HOOK_INIT(inode_link, irrevia_storage_link),
	LSM_HOOK_INIT(inode_rename, irrevia_storage_rename),
	LSM_HOOK_INIT(inode_unlink, irrevia_storage_unlink),
	LSM_HOOK_INIT(inode_rmdir, irrevia_storage_unlink),
	LSM_HOOK_INIT(inode_setattr, irrevia_storage_setattr),
	LSM_HOOK_INIT(inode_setxattr, irrevia_storage_setxattr),
	LSM_HOOK_INIT(inode_removexattr, irrevia_storage_removexattr),
	LSM_HOOK_INIT(inode_getxattr, irrevia_storage_getxattr),
	LSM_HOOK_INIT(inode_set_acl, irrevia_storage_set_acl),
	LSM_HOOK_INIT(inode_remove_acl, irrevia_storage_remove_acl),
	LSM_HOOK_INIT(inode_readlink, irrevia_storage_readlink),
	LSM_HOOK_INIT(path_mknod, irrevia_storage_mknod),
	LSM_HOOK_INIT(path_mkdir, irrevia_storage_mkdir),
	LSM_HOOK_INIT(path_truncate, irrevia_storage_truncate),
	LSM_HOOK_INIT(file_truncate, irrevia_storage_ftruncate),
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES
	LSM_HOOK_INIT(task_fix_setuid, irrevia_task_fix_setuid),
	LSM_HOOK_INIT(capset, irrevia_capset),
	LSM_HOOK_INIT(mmap_file, irrevia_code_mmap),
	LSM_HOOK_INIT(file_mprotect, irrevia_code_mprotect),
#endif
};

static int __init irrevia_init(void)
{
	security_add_hooks(irrevia_hooks, ARRAY_SIZE(irrevia_hooks), &irrevia_lsmid);
	irrevia_enabled = true;
	return 0;
}

static int __init irrevia_init_manifest(void)
{
	int ret;

	if (!irrevia_enabled) {
		if (IS_ENABLED(CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES))
			pr_warn("Irrevia Application Permissions is absent from the LSM stack\n");
		return 0;
	}
	if (!rodata_enabled)
		panic("Irrevia Application Permissions requires read-only kernel data");
	ret = irrevia_manifest_init();
	if (ret)
		panic("Irrevia executable manifest rejected (%d)", ret);
	return 0;
}
late_initcall_sync(irrevia_init_manifest);

DEFINE_LSM(irrevia_app_permissions) = {
	.id = &irrevia_lsmid,
	.init = irrevia_init,
	.blobs = &irrevia_blobs,
};
