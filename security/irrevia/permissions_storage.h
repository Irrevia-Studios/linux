/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2026 Irrevia Studios */
#ifndef _SECURITY_IRREVIA_PERMISSIONS_STORAGE_H
#define _SECURITY_IRREVIA_PERMISSIONS_STORAGE_H

#include <crypto/sha2.h>
#include <linux/list.h>
#include <linux/path.h>
#include <linux/poll.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <uapi/linux/irrevia.h>

struct cred;
struct inode;
struct irrevia_grants;
struct pid;
struct super_block;
struct xattr;

#define IRREVIA_STORAGE_XATTR "permissionsmanager"
#define IRREVIA_STORAGE_EVENT_LIMIT 64
#define IRREVIA_STORAGE_RULE_LIMIT 64

enum irrevia_storage_owner_kind {
	IRREVIA_STORAGE_OWNER_MANIFEST = 1,
	IRREVIA_STORAGE_OWNER_ARTIFACT,
	IRREVIA_STORAGE_OWNER_BROKER,
	IRREVIA_STORAGE_OWNER_INSTANCE,
};

struct irrevia_storage_owner {
	__le32 uid;
	u8 kind;
	u8 reserved[3];
	u8 principal[SHA384_DIGEST_SIZE];
	u8 scope_id[IRREVIA_STORAGE_SCOPE_ID_LEN];
};

struct irrevia_storage_super {
	bool managed;
	bool home_roots;
	bool key_ready;
	struct hmac_sha256_key owner_key;
};

struct irrevia_storage_inode {
	spinlock_t lock;
	struct irrevia_storage_owner owner;
	unsigned int state;
	bool home_root;
	kuid_t home_uid;
};

struct irrevia_storage_event {
	struct path path;
	struct pid *pid;
	struct irrevia_broker_file_event data;
};

struct irrevia_storage_queue {
	spinlock_t lock;
	wait_queue_head_t wait;
	unsigned int head;
	unsigned int count;
	struct irrevia_storage_event events[IRREVIA_STORAGE_EVENT_LIMIT];
};

struct irrevia_storage_rule {
	struct list_head node;
	struct list_head retired;
	struct rcu_head rcu;
	struct work_struct free_work;
	struct path path;
	u64 policy_generation;
	u64 account_generation;
	u64 expires;
	u32 mode;
	u32 access;
};

struct irrevia_storage_scopes {
	struct list_head rules;
	unsigned int count;
	u64 next_event;
	struct irrevia_storage_owner owner;
	bool owner_bound;
	bool issued;
};

struct irrevia_storage_super *irrevia_storage_super(const struct super_block *sb);
bool irrevia_storage_managed(const struct super_block *sb);
bool irrevia_storage_dentry_managed(struct dentry *dentry);
bool irrevia_storage_automatic_scope(const struct cred *cred);
struct irrevia_storage_inode *irrevia_storage_inode(const struct inode *inode);
bool irrevia_storage_owner(const struct cred *cred, struct irrevia_storage_owner *owner);
int irrevia_storage_manage(const struct irrevia_broker_storage *request);
int irrevia_storage_manage_home(const struct irrevia_broker_home *request);
int irrevia_storage_file_key(struct irrevia_broker_file_key *request);
int irrevia_storage_set_rule(struct irrevia_grants *grants,
			     const struct irrevia_broker_file_grant *request,
			     const struct path *path);
int irrevia_storage_bind_owner(struct irrevia_grants *grants,
			       const struct irrevia_broker_file_owner *request);
bool irrevia_storage_get_bound_owner(const struct irrevia_grants *grants,
				     struct irrevia_storage_owner *owner);
void irrevia_storage_instance_owner(const struct irrevia_grants *grants,
				    struct irrevia_storage_owner *owner);
void irrevia_storage_rule_retire(struct irrevia_storage_rule *rule);
enum irrevia_file_grant_mode irrevia_storage_rule_lookup(struct irrevia_grants *grants,
							 struct dentry *dentry,
							 unsigned int access,
							 u64 policy_generation);
bool irrevia_storage_event_snapshot(struct irrevia_grants *grants,
				     struct irrevia_broker_file_event *event);
void irrevia_storage_report(const struct path *path,
			     const struct irrevia_broker_file_event *event);
void irrevia_storage_queue_clear(struct irrevia_storage_queue *queue);
long irrevia_storage_next_event(struct irrevia_storage_queue *queue, u64 generation,
				 void __user *arg);
int irrevia_storage_open(struct file *file);
int irrevia_storage_file_access(struct file *file, unsigned int access);
int irrevia_storage_ioctl(struct file *file);
int irrevia_storage_receive(struct file *file);
int irrevia_storage_path_access(const struct path *path, unsigned int access);
int irrevia_storage_dentry_access(struct dentry *dentry, unsigned int access, bool full);
int irrevia_storage_init_inode(struct inode *inode, struct inode *dir, const struct qstr *name,
			       struct xattr *xattrs, int *xattr_count);
int irrevia_storage_alloc_inode(struct inode *inode);
void irrevia_storage_free_super(struct super_block *sb);
int irrevia_storage_create(const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode);
int irrevia_storage_mknod(const struct path *dir, struct dentry *dentry, umode_t mode,
			  unsigned int dev);
int irrevia_storage_mkdir(const struct path *dir, struct dentry *dentry, umode_t mode);
int irrevia_storage_inode_mknod(const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
				dev_t dev);
int irrevia_storage_symlink(const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, const char *name);
int irrevia_storage_link(const struct mnt_idmap *idmap, struct dentry *old,
			 struct inode *dir, struct dentry *new);
int irrevia_storage_rename(struct inode *old_dir, struct dentry *old,
			    struct inode *new_dir, struct dentry *new);
int irrevia_storage_unlink(struct inode *dir, struct dentry *dentry);
int irrevia_storage_setattr(const struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr);
int irrevia_storage_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
			      const void *value, size_t size, int flags);
int irrevia_storage_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name);
int irrevia_storage_getxattr(struct dentry *dentry, const char *name);
int irrevia_storage_set_acl(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
			     struct posix_acl *acl);
int irrevia_storage_remove_acl(const struct mnt_idmap *idmap, struct dentry *dentry, const char *name);
int irrevia_storage_readlink(struct dentry *dentry);
int irrevia_storage_truncate(const struct path *path);
int irrevia_storage_ftruncate(struct file *file);

#endif
