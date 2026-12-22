// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <crypto/pkcs7.h>
#include <crypto/sha2.h>
#include <generated/utsrelease.h>
#include <linux/capability.h>
#include <linux/dm-verity.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hex.h>
#include <linux/init.h>
#include <linux/irrevia_root.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <uapi/linux/irrevia.h>
#include <uapi/linux/romfs_fs.h>

#define IRREVIA_ROOT_CMS_MAX (64 * 1024)

static const char deployment_id[] = CONFIG_IRREVIA_ROOT_DEPLOYMENT_ID;
static const char deployment_chars[] __initconst =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
static const char ticket_purpose[16] = IRREVIA_ROOT_TICKET_PURPOSE;
static struct path initramfs_root __ro_after_init;
static bool enrollment_marker __ro_after_init;
static bool enrollment_readable __ro_after_init;
static bool enrollment_config_error __ro_after_init;
#ifdef CONFIG_IRREVIA_ROOT_ENROLLMENT_HASH
static u8 configured_marker[SHA256_DIGEST_SIZE] __initdata;
static bool marker_configured __initdata;
#endif

static DEFINE_MUTEX(root_lock);
static const struct vfsmount *pending_mount;
static struct path approved_root;
static struct irrevia_root_ticket_v1 accepted_ticket;
static bool ticket_accepted;
static bool initramfs_closed;

static_assert(sizeof(struct irrevia_root_ticket_v1) == 328);

static bool root_ticket_required(void)
{
	return IS_ENABLED(CONFIG_IRREVIA_ROOT_TICKET_REQUIRED) || enrollment_marker ||
	       enrollment_config_error;
}

void __init irrevia_root_capture_initramfs(const struct path *root)
{
	initramfs_root = *root;
	path_get(root);
}

void __init irrevia_root_enrollment_hash(const void *data, size_t len)
{
#ifdef CONFIG_IRREVIA_ROOT_ENROLLMENT_HASH
	if (marker_configured && len == sizeof(configured_marker) &&
	    !memcmp(data, configured_marker, len))
		enrollment_marker = true;
#endif
}

#ifdef CONFIG_IRREVIA_ROOT_ENROLLMENT_HASH
static int __init irrevia_root_enrollment_init(void)
{
	const char *configured = CONFIG_IRREVIA_ROOT_ENROLLMENT_HASH;

	if (!*configured)
		return 0;
	if (strlen(configured) != 2 * sizeof(configured_marker) ||
	    hex2bin(configured_marker, configured, sizeof(configured_marker))) {
		enrollment_config_error = true;
		pr_err("Irrevia root enrollment hash is invalid; requiring a ticket\n");
		return -EINVAL;
	}
	marker_configured = true;
	return 0;
}
core_initcall(irrevia_root_enrollment_init);
#endif

void __init irrevia_root_enrollment_status(bool dbx_read, bool mokx_read)
{
	enrollment_readable = dbx_read && mokx_read;
}

void irrevia_root_record_bdev(struct super_block *sb)
{
	if (dm_verity_bdev_has_locked_integrity(sb->s_bdev))
		sb->s_iflags |= SB_I_VERITY_LOCKED;
}

static bool supported_root_filesystem(const struct super_block *sb)
{
	if (!sb_rdonly(sb) || !(sb->s_iflags & SB_I_VERITY_LOCKED) ||
	    (sb->s_iflags & SB_I_EXTERNAL_DATA))
		return false;

	switch (sb->s_magic) {
	case EXT4_SUPER_MAGIC:
	case EROFS_SUPER_MAGIC_V1:
	case SQUASHFS_MAGIC:
	case ROMFS_MAGIC:
		return true;
	default:
		return false;
	}
}

static bool root_hash_format(u8 algorithm, struct dm_verity_root_hash *root)
{
	switch (algorithm) {
	case HASH_ALGO_SHA256:
		root->algorithm = "sha256";
		root->size = SHA256_DIGEST_SIZE;
		return true;
	case HASH_ALGO_SHA384:
		root->algorithm = "sha384";
		root->size = SHA384_DIGEST_SIZE;
		return true;
	case HASH_ALGO_SHA512:
		root->algorithm = "sha512";
		root->size = SHA512_DIGEST_SIZE;
		return true;
	default:
		return false;
	}
}

int irrevia_root_mount_begin(const struct vfsmount *mnt)
{
	struct dm_verity_root_hash root = {};
	struct dm_verity_root_hash *expected = NULL;
	int ret;

	guard(mutex)(&root_lock);
	if (approved_root.mnt || (!root_ticket_required() && !ticket_accepted))
		return 0;
	if (ticket_accepted) {
		root_hash_format(accepted_ticket.root_hash_algo, &root);
		root.hash = accepted_ticket.root_hash;
		expected = &root;
	}
	ret = dm_verity_bdev_check_root(mnt->mnt_sb->s_bdev, expected);
	if (ret == -ENODEV)
		return 0;
	if (ret || !ticket_accepted || initramfs_closed ||
	    !supported_root_filesystem(mnt->mnt_sb) || !capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (pending_mount)
		return -EBUSY;
	pending_mount = mnt;
	return 1;
}

void irrevia_root_mount_end(struct vfsmount *mnt, bool success)
{
	guard(mutex)(&root_lock);
	if (WARN_ON_ONCE(pending_mount != mnt))
		return;
	if (success) {
		approved_root.mnt = mnt;
		approved_root.dentry = mnt->mnt_root;
		path_get(&approved_root);
	}
	pending_mount = NULL;
}

static bool approved_root_matches(const struct path *path)
{
	return path_equal(path, &approved_root) &&
	       mnt_idmap(path->mnt) == &nop_mnt_idmap &&
	       supported_root_filesystem(path->mnt->mnt_sb);
}

static int root_change_allowed(const struct path *path)
{
	if (!root_ticket_required() && !ticket_accepted)
		return 0;
	if (!initramfs_closed && path_equal(path, &initramfs_root))
		return 0;
	return approved_root_matches(path) ? 0 : -EACCES;
}

int irrevia_root_chroot(struct fs_struct *fs, const struct path *path)
{
	struct path previous __free(path_put) = {};
	int ret = 0;

	if (fs == userspace_init_fs) {
		guard(mutex)(&root_lock);
		ret = root_change_allowed(path);
		if (!ret) {
			/* Keep the old mount alive until root_lock has been dropped. */
			get_fs_root(fs, &previous);
			set_fs_root(fs, path);
			initramfs_closed |= !path_equal(path, &initramfs_root);
		}
	} else {
		set_fs_root(fs, path);
	}
	return ret;
}

int irrevia_root_pivot_begin(const struct path *old, const struct path *new)
{
	struct path host_root __free(path_put) = {};
	int ret;

	if (!userspace_init_fs)
		return 0;
	mutex_lock(&root_lock);
	get_fs_root(userspace_init_fs, &host_root);
	if (!path_equal(&host_root, old)) {
		mutex_unlock(&root_lock);
		return 0;
	}
	ret = root_change_allowed(new);
	if (ret) {
		mutex_unlock(&root_lock);
		return ret;
	}
	return 1;
}

void irrevia_root_pivot_end(void)
{
	initramfs_closed = true;
	mutex_unlock(&root_lock);
}

bool irrevia_root_exec_allowed(const struct file *file, bool pid1)
{
	struct path root __free(path_put) = {};

	guard(mutex)(&root_lock);
	if (!root_ticket_required() && !ticket_accepted)
		return true;
	if (!userspace_init_fs)
		return false;
	get_fs_root(userspace_init_fs, &root);
	if (pid1 && !initramfs_closed && path_equal(&root, &initramfs_root))
		return file->f_path.mnt == root.mnt;
	return approved_root_matches(&root) && file->f_path.mnt == root.mnt;
}

static int root_ticket_verify(const void *raw, size_t size,
			      const u8 nonce[IRREVIA_ROOT_NONCE_LEN],
			      struct irrevia_root_ticket_v1 *ticket)
{
	struct dm_verity_root_hash root = {};
	u8 nonce_sha384[SHA384_DIGEST_SIZE];
	size_t cert_size = irrevia_root_ticket_certificate_end - irrevia_root_ticket_certificate;
	const void *content;
	size_t length;
	int ret;

	ret = pkcs7_verify_cert_data(raw, size, irrevia_root_ticket_certificate, cert_size,
				      &content, &length);
	if (ret)
		return ret;
	if (length != sizeof(*ticket))
		return -EBADMSG;
	memcpy(ticket, content, sizeof(*ticket));

	if (memcmp(ticket->purpose, ticket_purpose, sizeof(ticket_purpose)) ||
	    memchr_inv(ticket->reserved, 0, sizeof(ticket->reserved)) ||
	    !root_hash_format(ticket->root_hash_algo, &root) ||
	    memchr_inv(ticket->root_hash + root.size, 0, sizeof(ticket->root_hash) - root.size))
		return -EBADMSG;
	if (le32_to_cpu(ticket->generation) != CONFIG_IRREVIA_KERNEL_ROLLBACK_INDEX ||
	    memcmp(ticket->deployment_id, deployment_id, sizeof(deployment_id)) ||
	    memchr_inv(ticket->deployment_id + sizeof(deployment_id), 0,
		       sizeof(ticket->deployment_id) - sizeof(deployment_id)) ||
	    memcmp(ticket->release, UTS_RELEASE, sizeof(UTS_RELEASE)) ||
	    memchr_inv(ticket->release + sizeof(UTS_RELEASE), 0,
		       sizeof(ticket->release) - sizeof(UTS_RELEASE)))
		return -EKEYREJECTED;
	if (!memchr_inv(ticket->hardware_commitment, 0, sizeof(ticket->hardware_commitment)) ||
	    !memchr_inv(ticket->endorsement_commitment, 0, sizeof(ticket->endorsement_commitment)))
		return -EBADMSG;
	sha384(nonce, IRREVIA_ROOT_NONCE_LEN, nonce_sha384);
	return memcmp(nonce_sha384, ticket->nonce_sha384, sizeof(nonce_sha384)) ?
	       -EKEYREJECTED : 0;
}

static bool root_ticket_phase_open(void)
{
	struct path root __free(path_put) = {};

	if (initramfs_closed || !userspace_init_fs)
		return false;
	get_fs_root(userspace_init_fs, &root);
	return path_equal(&root, &initramfs_root);
}

static long root_ticket_ioctl(struct file *file, unsigned int command,
			       unsigned long argument)
{
	struct irrevia_root_ticket_submit request;
	struct irrevia_root_ticket_v1 ticket;
	void *raw;
	int ret;

	if (command != IRREVIA_ROOT_SUBMIT_TICKET)
		return -ENOTTY;
	if (!(file->f_mode & FMODE_WRITE) || !capable(CAP_SYS_ADMIN))
		return -EACCES;
	scoped_guard(mutex, &root_lock) {
		if (!root_ticket_phase_open())
			return -EACCES;
		if (ticket_accepted)
			return -EALREADY;
	}
	if (copy_from_user(&request, (void __user *)argument, sizeof(request))) {
		ret = -EFAULT;
		goto erase;
	}
	if (request.flags || !request.cms_size || request.cms_size > IRREVIA_ROOT_CMS_MAX) {
		ret = -EINVAL;
		goto erase;
	}
	if (!memchr_inv(request.nonce, 0, sizeof(request.nonce))) {
		ret = -EINVAL;
		goto erase;
	}
	raw = memdup_user(u64_to_user_ptr(request.cms), request.cms_size);
	if (IS_ERR(raw)) {
		ret = PTR_ERR(raw);
		goto erase;
	}
	ret = root_ticket_verify(raw, request.cms_size, request.nonce, &ticket);
	kfree(raw);
	if (!ret) {
		guard(mutex)(&root_lock);
		if (!root_ticket_phase_open())
			ret = -EACCES;
		else if (ticket_accepted)
			ret = -EALREADY;
		else {
			accepted_ticket = ticket;
			ticket_accepted = true;
		}
	}
erase:
	memzero_explicit(&request, sizeof(request));
	return ret;
}

static ssize_t root_status_read(struct file *file, char __user *buffer,
				size_t size, loff_t *pos)
{
	const char *enrollment = enrollment_config_error ? "invalid" :
				 enrollment_marker ? "marked" :
				 enrollment_readable ? "absent" : "unreadable";
	char status[128];
	int length;

	scoped_guard(mutex, &root_lock) {
		length = scnprintf(status, sizeof(status),
				   "enrollment=%s required=%u ticket=%u root=%u handoff=%u\n",
				   enrollment, root_ticket_required(), ticket_accepted,
				   !!approved_root.mnt, initramfs_closed);
	}
	return simple_read_from_buffer(buffer, size, pos, status, length);
}

static const struct file_operations root_ticket_fops = {
	.read = root_status_read,
	.unlocked_ioctl = root_ticket_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static int __init irrevia_root_ticket_init(void)
{
	BUILD_BUG_ON(sizeof(deployment_id) > sizeof(accepted_ticket.deployment_id));
	BUILD_BUG_ON(sizeof(UTS_RELEASE) > sizeof(accepted_ticket.release));
	if (strspn(deployment_id, deployment_chars) != sizeof(deployment_id) - 1)
		return -EINVAL;
	return PTR_ERR_OR_ZERO(securityfs_create_file("irrevia_verified_root", 0644,
						     NULL, NULL, &root_ticket_fops));
}
late_initcall_sync(irrevia_root_ticket_init);
