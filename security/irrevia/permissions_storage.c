// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <crypto/utils.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/exportfs.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/lsm_hooks.h>
#include <linux/magic.h>
#include <linux/mnt_idmapping.h>
#include <linux/nsproxy.h>
#include <linux/pid.h>
#include <linux/pidfd.h>
#include <linux/random.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>
#include <linux/xattr.h>

#include "permissions_grants.h"
#include "permissions_storage.h"
#include "roles.h"

enum irrevia_owner_state {
	IRREVIA_OWNER_UNCHECKED,
	IRREVIA_OWNER_UNKNOWN,
	IRREVIA_OWNER_KNOWN,
};

struct irrevia_storage_label {
	u8 version;
	u8 reserved[3];
	struct irrevia_storage_owner owner;
	u8 mac[SHA256_DIGEST_SIZE];
};

bool irrevia_storage_managed(const struct super_block *sb)
{
	/* Pair with publication of the owner key during enrollment. */
	return smp_load_acquire(&irrevia_storage_super(sb)->managed);
}

bool irrevia_storage_dentry_managed(struct dentry *dentry)
{
	struct dentry *cursor;
	unsigned int seq;
	bool in_home;

	if (irrevia_storage_managed(dentry->d_sb))
		return true;
	if (!smp_load_acquire(&irrevia_storage_super(dentry->d_sb)->home_roots))
		return false;

	guard(rcu)();
	do {
		seq = read_seqbegin(&rename_lock);
		cursor = dentry;
		in_home = false;
		for (;;) {
			struct inode *inode = READ_ONCE(cursor->d_inode);
			struct dentry *parent = READ_ONCE(cursor->d_parent);

			if (inode && smp_load_acquire(&irrevia_storage_inode(inode)->home_root)) {
				in_home = true;
				break;
			}
			if (cursor == parent || read_seqretry(&rename_lock, seq))
				break;
			cursor = parent;
		}
	} while (read_seqretry(&rename_lock, seq));
	return in_home;
}

bool irrevia_storage_automatic_scope(const struct cred *cred)
{
	return irrevia_broker_server_profile() && !irrevia_cred_has_host_role(cred) &&
	       (cred->user_ns != &init_user_ns ||
		(current->nsproxy && current->nsproxy->mnt_ns != init_nsproxy.mnt_ns));
}

static bool irrevia_storage_server_data(const struct cred *cred, const struct super_block *sb)
{
	if (!irrevia_storage_automatic_scope(cred) ||
	    (sb_rdonly(sb) && sb->s_user_ns == &init_user_ns))
		return false;

	switch (sb->s_magic) {
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
	case CGROUP2_SUPER_MAGIC:
	case SECURITYFS_MAGIC:
	case DEVPTS_SUPER_MAGIC:
		return false;
	default:
		return true;
	}
}

static bool irrevia_storage_backed_by_managed(struct dentry *dentry)
{
	struct dentry *real;

	if (!(dentry->d_flags & DCACHE_OP_REAL) || !d_is_reg(dentry))
		return false;
	real = d_real(dentry, D_REAL_DATA);
	if (real != dentry && irrevia_storage_dentry_managed(real))
		return true;
	real = d_real(dentry, D_REAL_METADATA);
	return real != dentry && irrevia_storage_dentry_managed(real);
}

static int irrevia_storage_prepare_key(struct irrevia_storage_super *storage, u32 flags,
				      const u8 *owner_key)
{
	struct hmac_sha256_key prepared = {};
	u8 key[IRREVIA_STORAGE_KEY_LEN];
	int ret = 0;

	if (flags & ~IRREVIA_STORAGE_PERSISTENT_OWNER)
		return -EINVAL;
	if (flags & IRREVIA_STORAGE_PERSISTENT_OWNER) {
		if (!memchr_inv(owner_key, 0, sizeof(key)))
			return -EINVAL;
		memcpy(key, owner_key, sizeof(key));
	} else if (storage->key_ready) {
		return 0;
	} else {
		get_random_bytes(key, sizeof(key));
	}
	hmac_sha256_preparekey(&prepared, key, sizeof(key));
	memzero_explicit(key, sizeof(key));
	if (storage->key_ready) {
		if (crypto_memneq(&prepared, &storage->owner_key, sizeof(prepared)))
			ret = -EEXIST;
	} else {
		storage->owner_key = prepared;
		smp_store_release(&storage->key_ready, true);
	}
	memzero_explicit(&prepared, sizeof(prepared));
	return ret;
}

int irrevia_storage_manage(const struct irrevia_broker_storage *request)
{
	struct irrevia_storage_super *storage;
	struct super_block *sb;
	int ret;

	CLASS(fd_raw, root)(request->rootfd);

	if (fd_empty(root))
		return -EBADF;
	sb = file_inode(fd_file(root))->i_sb;
	if (fd_file(root)->f_path.dentry != sb->s_root)
		return -EINVAL;
	storage = irrevia_storage_super(sb);
	if (irrevia_storage_managed(sb))
		return -EALREADY;

	ret = irrevia_storage_prepare_key(storage, request->flags, request->owner_key);
	if (ret)
		return ret;
	/* Access checks may read the key as soon as enrollment is visible. */
	smp_store_release(&storage->managed, true);
	return 0;
}

int irrevia_storage_manage_home(const struct irrevia_broker_home *request)
{
	struct irrevia_storage_inode *home;
	struct irrevia_storage_super *storage;
	struct inode *inode;
	struct file *file;
	kuid_t uid = make_kuid(&init_user_ns, request->owner_uid);
	int ret;

	CLASS(fd_raw, root)(request->rootfd);

	if (request->reserved || !uid_valid(uid) || uid_eq(uid, GLOBAL_ROOT_UID))
		return -EINVAL;
	if (fd_empty(root))
		return -EBADF;
	file = fd_file(root);
	inode = file_inode(file);
	if (!S_ISDIR(inode->i_mode) ||
	    !vfsuid_eq_kuid(i_uid_into_vfsuid(mnt_idmap(file->f_path.mnt), inode), uid))
		return -EACCES;
	home = irrevia_storage_inode(inode);
	if (home->home_root && !uid_eq(home->home_uid, uid))
		return -EACCES;
	storage = irrevia_storage_super(inode->i_sb);
	ret = irrevia_storage_prepare_key(storage, request->flags, request->owner_key);
	if (ret)
		return ret;
	home->home_uid = uid;
	smp_store_release(&home->home_root, true);
	smp_store_release(&storage->home_roots, true);
	return 0;
}

int irrevia_storage_file_key(struct irrevia_broker_file_key *request)
{
	struct inode *inode;
	int words = IRREVIA_FILE_HANDLE_BYTES / sizeof(u32);
	u32 handle[IRREVIA_FILE_HANDLE_BYTES / sizeof(u32)] = {};
	int type;

	CLASS(fd_raw, target)(request->targetfd);

	if (request->reserved)
		return -EINVAL;
	if (fd_empty(target))
		return -EBADF;
	inode = file_inode(fd_file(target));
	if (uuid_is_null(&inode->i_sb->s_uuid) ||
	    !irrevia_storage_dentry_managed(fd_file(target)->f_path.dentry))
		return -EOPNOTSUPP;
	type = exportfs_encode_inode_fh(inode, (struct fid *)handle, &words, NULL, 0);
	if (type <= 0 || type == FILEID_INVALID || words <= 0 || words > ARRAY_SIZE(handle))
		return -EOPNOTSUPP;
	request->type = type;
	request->length = words * sizeof(u32);
	memcpy(request->uuid, &inode->i_sb->s_uuid, sizeof(request->uuid));
	memcpy(request->handle, handle, sizeof(request->handle));
	return 0;
}

static bool irrevia_storage_mac(struct inode *inode,
				const struct irrevia_storage_label *label, u8 *mac)
{
	static const char domain[] = "Irrevia file owner v1";
	struct irrevia_storage_super *storage = irrevia_storage_super(inode->i_sb);
	struct hmac_sha256_ctx ctx;
	u32 handle[MAX_HANDLE_SZ / sizeof(u32)] = {};
	int words = ARRAY_SIZE(handle);
	int type;
	__le32 encoded_type;
	if (!smp_load_acquire(&storage->key_ready))
		return false;

	/* Require the filesystem's own stable inode handle and generation. */
	type = exportfs_encode_inode_fh(inode, (struct fid *)handle, &words, NULL, 0);
	if (type <= 0 || type == FILEID_INVALID || words <= 0 || words > ARRAY_SIZE(handle))
		return false;
	encoded_type = cpu_to_le32(type);
	hmac_sha256_init(&ctx, &storage->owner_key);
	hmac_sha256_update(&ctx, domain, sizeof(domain));
	hmac_sha256_update(&ctx, (const u8 *)&inode->i_sb->s_uuid, sizeof(inode->i_sb->s_uuid));
	hmac_sha256_update(&ctx, (const u8 *)&encoded_type, sizeof(encoded_type));
	hmac_sha256_update(&ctx, (const u8 *)handle, words * sizeof(*handle));
	hmac_sha256_update(&ctx, (const u8 *)label, offsetof(struct irrevia_storage_label, mac));
	hmac_sha256_final(&ctx, mac);
	return true;
}

static void irrevia_storage_publish_owner(struct inode *inode,
					  const struct irrevia_storage_owner *owner)
{
	struct irrevia_storage_inode *storage = irrevia_storage_inode(inode);

	guard(spinlock)(&storage->lock);
	if (storage->state != IRREVIA_OWNER_UNCHECKED)
		return;
	if (owner) {
		storage->owner = *owner;
		/* The owner is immutable once published to the I/O hooks. */
		smp_store_release(&storage->state, IRREVIA_OWNER_KNOWN);
	} else {
		WRITE_ONCE(storage->state, IRREVIA_OWNER_UNKNOWN);
	}
}

static bool irrevia_storage_inode_managed(struct inode *inode)
{
	struct dentry *alias;
	bool managed;

	if (irrevia_storage_managed(inode->i_sb))
		return true;
	if (!smp_load_acquire(&irrevia_storage_super(inode->i_sb)->home_roots))
		return false;
	alias = d_find_any_alias(inode);
	if (!alias)
		return false;
	managed = irrevia_storage_dentry_managed(alias);
	dput(alias);
	return managed;
}

int irrevia_storage_init_inode(struct inode *inode, struct inode *dir, const struct qstr *name,
			       struct xattr *xattrs, int *xattr_count)
{
	struct irrevia_storage_label label = { .version = 1 };
	struct xattr *xattr;
	void *value;

	if ((!(dir ? irrevia_storage_inode_managed(dir) : irrevia_storage_managed(inode->i_sb)) &&
	     !irrevia_storage_server_data(current_cred(), inode->i_sb)) ||
	    !irrevia_storage_owner(current_cred(), &label.owner))
		return -EOPNOTSUPP;

	irrevia_storage_publish_owner(inode, &label.owner);
	if (!xattrs || !irrevia_storage_mac(inode, &label, label.mac))
		return -EOPNOTSUPP;
	value = kmemdup(&label, sizeof(label), GFP_NOFS);
	if (!value)
		return -ENOMEM;
	xattr = lsm_get_xattr_slot(xattrs, xattr_count);
	xattr->name = IRREVIA_STORAGE_XATTR;
	xattr->value = value;
	xattr->value_len = sizeof(label);
	return 0;
}

static void irrevia_storage_load_owner(const struct file *file)
{
	struct inode *inode = file_inode(file);
	struct irrevia_storage_label label;
	struct irrevia_storage_owner owner;
	u8 mac[SHA256_DIGEST_SIZE];
	ssize_t size;

	/* Skip repeat loads once the inode's owner state has been published. */
	if (smp_load_acquire(&irrevia_storage_inode(inode)->state) != IRREVIA_OWNER_UNCHECKED)
		return;
	if ((file->f_mode & FMODE_CREATED) && irrevia_storage_owner(current_cred(), &owner)) {
		irrevia_storage_publish_owner(inode, &owner);
		return;
	}
	size = __vfs_getxattr(file->f_path.dentry, inode,
			      XATTR_SECURITY_PREFIX IRREVIA_STORAGE_XATTR, &label, sizeof(label));
	if (size == sizeof(label) && label.version == 1 &&
	    irrevia_storage_mac(inode, &label, mac) && !crypto_memneq(label.mac, mac, sizeof(mac)))
		irrevia_storage_publish_owner(inode, &label.owner);
	else if (size >= 0 || size == -ENODATA || size == -EOPNOTSUPP || size == -ERANGE)
		irrevia_storage_publish_owner(inode, NULL);
}

static unsigned int irrevia_storage_decision(const struct cred *cred, struct dentry *dentry,
					     unsigned int access, bool full,
					     struct irrevia_grants *grants, u64 generation)
{
	struct irrevia_storage_inode *inode;
	struct irrevia_storage_owner owner;

	if (irrevia_cred_has_host_role(cred))
		return 0;
	if (!grants || !generation)
		return IRREVIA_FILE_EVENT_NO_GRANT;

	switch (irrevia_storage_rule_lookup(grants, dentry, access, generation)) {
	case IRREVIA_FILE_GRANT_FULL:
		return 0;
	case IRREVIA_FILE_GRANT_DENY:
		return UINT_MAX;
	case IRREVIA_FILE_GRANT_LIMITED:
		break;
	default:
		if (!irrevia_storage_automatic_scope(cred))
			return IRREVIA_FILE_EVENT_NO_GRANT;
		break;
	}
	if (full)
		return IRREVIA_FILE_EVENT_NO_GRANT;
	if (access == IRREVIA_FILE_CREATE)
		return 0;
	if (d_really_is_negative(dentry))
		return IRREVIA_FILE_EVENT_UNKNOWN_OWNER;
	inode = irrevia_storage_inode(d_inode(dentry));
	/* Pair with the owner publication during creation or label load. */
	if (smp_load_acquire(&inode->state) != IRREVIA_OWNER_KNOWN)
		return IRREVIA_FILE_EVENT_UNKNOWN_OWNER;
	if (irrevia_storage_owner(cred, &owner) && !memcmp(&owner, &inode->owner, sizeof(owner)))
		return 0;
	return IRREVIA_FILE_EVENT_OTHER_OWNER;
}

int irrevia_storage_dentry_access(struct dentry *dentry, unsigned int access, bool full)
{
	const struct cred *cred = current_cred();

	if (!irrevia_storage_dentry_managed(dentry)) {
		if (irrevia_storage_backed_by_managed(dentry) &&
		    !irrevia_cred_has_host_role(cred))
			return -EACCES;
		if (!irrevia_storage_server_data(cred, dentry->d_sb))
			return 0;
	}
	return irrevia_storage_decision(cred, dentry, access, full, irrevia_cred_grants(cred),
					irrevia_broker_generation()) ? -EACCES : 0;
}

static int irrevia_storage_check_path(const struct cred *cred, const struct path *path,
				      unsigned int access)
{
	struct irrevia_broker_file_event event = { .access = access };
	struct irrevia_grants *grants;

	if (!access)
		return 0;
	if (!irrevia_storage_dentry_managed(path->dentry)) {
		if (irrevia_storage_backed_by_managed(path->dentry) &&
		    !irrevia_cred_has_host_role(cred))
			return -EACCES;
		if (!irrevia_storage_server_data(cred, path->dentry->d_sb))
			return 0;
	}
	grants = irrevia_cred_grants(cred);
	event.policy_generation = irrevia_broker_generation();
	event.reason = irrevia_storage_decision(cred, path->dentry, access, false, grants,
						event.policy_generation);
	if (!event.reason)
		return 0;
	if (cred == current_cred() && grants && event.policy_generation &&
	    event.reason != UINT_MAX && irrevia_storage_event_snapshot(grants, &event))
		irrevia_storage_report(path, &event);
	return -EACCES;
}

int irrevia_storage_path_access(const struct path *path, unsigned int access)
{
	return irrevia_storage_check_path(current_cred(), path, access);
}

int irrevia_storage_file_access(struct file *file, unsigned int access)
{
	const struct cred *cred = current_cred();

	if (!S_ISREG(file_inode(file)->i_mode))
		return 0;
	/* ELF loading can continue after exec installs the new app credentials. */
	if (access == IRREVIA_FILE_READ && current->in_execve && (file->f_flags & __FMODE_EXEC))
		cred = file->f_cred;
	return irrevia_storage_check_path(cred, &file->f_path, access);
}

static unsigned int irrevia_storage_open_access(const struct file *file)
{
	unsigned int access = 0;

	if (file->f_mode & FMODE_READ)
		access |= IRREVIA_FILE_READ;
	if ((file->f_mode & FMODE_WRITE) || (file->f_flags & O_TRUNC))
		access |= IRREVIA_FILE_WRITE;
	return access;
}

int irrevia_storage_open(struct file *file)
{
	if (!S_ISREG(file_inode(file)->i_mode))
		return 0;
	if (irrevia_storage_dentry_managed(file->f_path.dentry) ||
	    irrevia_storage_server_data(current_cred(), file_inode(file)->i_sb))
		irrevia_storage_load_owner(file);
	return irrevia_storage_path_access(&file->f_path, irrevia_storage_open_access(file));
}

int irrevia_storage_receive(struct file *file)
{
	if (!S_ISREG(file_inode(file)->i_mode))
		return 0;
	return irrevia_storage_path_access(&file->f_path, irrevia_storage_open_access(file));
}

int irrevia_storage_ioctl(struct file *file)
{
	if (S_ISDIR(file_inode(file)->i_mode) && irrevia_storage_managed(file_inode(file)->i_sb) &&
	    !irrevia_cred_has_host_role(current_cred()))
		return -EACCES;
	return irrevia_storage_file_access(file, IRREVIA_FILE_READ | IRREVIA_FILE_WRITE);
}

int irrevia_storage_alloc_inode(struct inode *inode)
{
	spin_lock_init(&irrevia_storage_inode(inode)->lock);
	return 0;
}

void irrevia_storage_free_super(struct super_block *sb)
{
	struct irrevia_storage_super *storage;

	if (!sb->s_security)
		return;
	storage = irrevia_storage_super(sb);
	memzero_explicit(&storage->owner_key, sizeof(storage->owner_key));
}

int irrevia_storage_create(const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_CREATE, false);
}

int irrevia_storage_mknod(const struct path *dir, struct dentry *dentry, umode_t mode,
			  unsigned int dev)
{
	return irrevia_storage_path_access(dir, IRREVIA_FILE_CREATE);
}

int irrevia_storage_mkdir(const struct path *dir, struct dentry *dentry, umode_t mode)
{
	return irrevia_storage_path_access(dir, IRREVIA_FILE_CREATE);
}

int irrevia_storage_inode_mknod(const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode, dev_t dev)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_CREATE, !S_ISREG(mode));
}

int irrevia_storage_symlink(const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, const char *name)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_CREATE, false);
}

int irrevia_storage_link(const struct mnt_idmap *idmap, struct dentry *old,
			 struct inode *dir, struct dentry *new)
{
	int ret;

	if (!irrevia_cred_has_host_role(current_cred()) &&
	    irrevia_storage_dentry_managed(old) != irrevia_storage_dentry_managed(new))
		return -EACCES;
	ret = irrevia_storage_dentry_access(old, IRREVIA_FILE_WRITE, false);

	return ret ?: irrevia_storage_dentry_access(new, IRREVIA_FILE_CREATE, false);
}

int irrevia_storage_rename(struct inode *old_dir, struct dentry *old,
			    struct inode *new_dir, struct dentry *new)
{
	int ret;

	if (!irrevia_cred_has_host_role(current_cred()) &&
	    irrevia_storage_dentry_managed(old) != irrevia_storage_dentry_managed(new))
		return -EACCES;
	ret = irrevia_storage_dentry_access(old, IRREVIA_FILE_WRITE, d_is_dir(old));

	if (ret)
		return ret;
	if (d_really_is_negative(new))
		return irrevia_storage_dentry_access(new, IRREVIA_FILE_CREATE, d_is_dir(old));
	return irrevia_storage_dentry_access(new, IRREVIA_FILE_WRITE, d_is_dir(new));
}

int irrevia_storage_unlink(struct inode *dir, struct dentry *dentry)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_WRITE, false);
}

int irrevia_storage_setattr(const struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_WRITE, false);
}

static int irrevia_storage_change_xattr(struct dentry *dentry, const char *name)
{
	if (!strcmp(name, XATTR_SECURITY_PREFIX IRREVIA_STORAGE_XATTR))
		return -EPERM;
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_WRITE, false);
}

int irrevia_storage_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name)
{
	return irrevia_storage_change_xattr(dentry, name);
}

int irrevia_storage_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
			      const void *value, size_t size, int flags)
{
	return irrevia_storage_change_xattr(dentry, name);
}

int irrevia_storage_getxattr(struct dentry *dentry, const char *name)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_READ, false);
}

int irrevia_storage_set_acl(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
			     struct posix_acl *acl)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_WRITE, false);
}

int irrevia_storage_remove_acl(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_WRITE, false);
}

int irrevia_storage_readlink(struct dentry *dentry)
{
	return irrevia_storage_dentry_access(dentry, IRREVIA_FILE_READ, false);
}

int irrevia_storage_truncate(const struct path *path)
{
	return irrevia_storage_path_access(path, IRREVIA_FILE_WRITE);
}

int irrevia_storage_ftruncate(struct file *file)
{
	return irrevia_storage_file_access(file, IRREVIA_FILE_WRITE);
}

static void irrevia_storage_rule_free(struct work_struct *work)
{
	struct irrevia_storage_rule *rule =
		container_of(work, struct irrevia_storage_rule, free_work);

	path_put(&rule->path);
	kfree(rule);
}

static void irrevia_storage_rule_free_rcu(struct rcu_head *rcu)
{
	struct irrevia_storage_rule *rule = container_of(rcu, struct irrevia_storage_rule, rcu);

	INIT_WORK(&rule->free_work, irrevia_storage_rule_free);
	schedule_work(&rule->free_work);
}

void irrevia_storage_rule_retire(struct irrevia_storage_rule *rule)
{
	call_rcu(&rule->rcu, irrevia_storage_rule_free_rcu);
}

static bool irrevia_storage_pop(struct irrevia_storage_queue *queue,
				struct irrevia_storage_event *event)
{
	guard(spinlock)(&queue->lock);
	if (!queue->count)
		return false;
	*event = queue->events[queue->head];
	queue->head = (queue->head + 1) % IRREVIA_STORAGE_EVENT_LIMIT;
	queue->count--;
	return true;
}

void irrevia_storage_queue_clear(struct irrevia_storage_queue *queue)
{
	struct irrevia_storage_event event;

	while (irrevia_storage_pop(queue, &event)) {
		path_put(&event.path);
		put_pid(event.pid);
	}
}

static int irrevia_storage_install_event(struct irrevia_storage_event *event, void __user *arg)
{
	struct file *pid_file, *target;
	int pidfd, targetfd;
	int ret;

	pidfd = pidfd_prepare(event->pid, PIDFD_THREAD, &pid_file);
	if (pidfd < 0)
		return pidfd;
	targetfd = get_unused_fd_flags(O_CLOEXEC);
	if (targetfd < 0) {
		ret = targetfd;
		goto put_pidfd;
	}
	target = dentry_open(&event->path, O_PATH, current_cred());
	if (IS_ERR(target)) {
		ret = PTR_ERR(target);
		goto put_targetfd;
	}
	event->data.pidfd = pidfd;
	event->data.targetfd = targetfd;
	if (copy_to_user(arg, &event->data, sizeof(event->data))) {
		ret = -EFAULT;
		fput(target);
		goto put_targetfd;
	}
	fd_install(pidfd, pid_file);
	fd_install(targetfd, target);
	return 0;

put_targetfd:
	put_unused_fd(targetfd);
put_pidfd:
	fput(pid_file);
	put_unused_fd(pidfd);
	return ret;
}

long irrevia_storage_next_event(struct irrevia_storage_queue *queue, u64 generation,
				 void __user *arg)
{
	struct irrevia_storage_event event;
	int ret;

	while (irrevia_storage_pop(queue, &event)) {
		ret = event.data.policy_generation == generation ?
			irrevia_storage_install_event(&event, arg) : -ESTALE;
		path_put(&event.path);
		put_pid(event.pid);
		if (ret != -ESTALE && ret != -ESRCH)
			return ret;
	}
	return -EAGAIN;
}
