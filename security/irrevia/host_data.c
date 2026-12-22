// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Irrevia Studios

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/lsm_hooks.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/sched.h>
#include <linux/user_namespace.h>
#include <linux/xattr.h>

#include "host_data.h"
#include "roles.h"

#define HOST_DATA_XATTR "irrevia_untrusted_write"
#define HOST_DATA_XATTR_NAME (XATTR_SECURITY_PREFIX HOST_DATA_XATTR)

enum host_data_state {
	HOST_DATA_UNKNOWN,
	HOST_DATA_UNMARKED,
	HOST_DATA_UNSUPPORTED,
	HOST_DATA_MARKED,
};

static const u8 host_data_version = 1;
struct lsm_blob_sizes irrevia_host_data_blobs __ro_after_init = {
	.lbs_inode = sizeof(int),
	.lbs_xattr_count = 1,
};

static int *host_data_inode(const struct inode *inode)
{
	return inode->i_security + irrevia_host_data_blobs.lbs_inode;
}

static bool host_data_unprivileged(void)
{
	const struct cred *cred = current_cred();

	return cred->user_ns != &init_user_ns ||
	       __kuid_val(cred->euid) >= CONFIG_IRREVIA_FIRST_REGULAR_UID ||
	       __kuid_val(cred->fsuid) >= CONFIG_IRREVIA_FIRST_REGULAR_UID;
}

static bool host_data_track(const struct inode *inode)
{
	return S_ISREG(inode->i_mode) && !IS_PRIVATE(inode) && inode->i_security;
}

static int host_data_init_inode(struct inode *inode, struct inode *dir,
				 const struct qstr *name, struct xattr *xattrs,
				 int *xattr_count)
{
	struct xattr *xattr;
	u8 *value;

	if (!xattrs || !host_data_track(inode) || !host_data_unprivileged())
		return -EOPNOTSUPP;

	value = kmemdup(&host_data_version, sizeof(host_data_version), GFP_NOFS);
	if (!value)
		return -ENOMEM;
	xattr = lsm_get_xattr_slot(xattrs, xattr_count);
	xattr->name = HOST_DATA_XATTR;
	xattr->value = value;
	xattr->value_len = sizeof(host_data_version);
	WRITE_ONCE(*host_data_inode(inode), HOST_DATA_MARKED);
	return 0;
}

/* Caller holds the inode lock and filesystem write access. */
static int host_data_mark(const struct mnt_idmap *idmap, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	int *state = host_data_inode(inode);
	int ret;

	if (READ_ONCE(*state) >= HOST_DATA_UNSUPPORTED)
		return 0;

	/*
	 * Internal provenance updates are independent of the caller's xattr
	 * permissions. Protection hooks keep an installed marker in place.
	 */
	ret = __vfs_setxattr(idmap, dentry, inode, HOST_DATA_XATTR_NAME,
			     &host_data_version, sizeof(host_data_version), XATTR_CREATE);
	if (ret == -EOPNOTSUPP) {
		cmpxchg(state, HOST_DATA_UNKNOWN, HOST_DATA_UNSUPPORTED);
		cmpxchg(state, HOST_DATA_UNMARKED, HOST_DATA_UNSUPPORTED);
		return 0;
	}
	if (ret && ret != -EEXIST)
		return ret;

	WRITE_ONCE(*state, HOST_DATA_MARKED);
	return 0;
}

static int host_data_mark_file(struct file *file)
{
	struct inode *inode = file_inode(file);
	int ret;

	if (!host_data_unprivileged() || !host_data_track(inode) ||
	    !(inode->i_opflags & IOP_XATTR) ||
	    !(file->f_mode & FMODE_WRITE) ||
	    READ_ONCE(*host_data_inode(inode)) >= HOST_DATA_UNSUPPORTED)
		return 0;

	/*
	 * Some I/O paths already hold a filesystem write reference. Avoid
	 * waiting for a freezer while such a reference can be held.
	 */
	if (!sb_start_write_trylock(inode->i_sb))
		return -EAGAIN;
	ret = mnt_get_write_access(file->f_path.mnt);
	if (!ret) {
		inode_lock(inode);
		ret = host_data_mark(file_mnt_idmap(file), file_dentry(file));
		inode_unlock(inode);
		mnt_put_write_access(file->f_path.mnt);
	}
	sb_end_write(inode->i_sb);
	return ret;
}

static int host_data_inode_setattr(const struct mnt_idmap *idmap, struct dentry *dentry,
				    struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);

	if (!(attr->ia_valid & ATTR_SIZE) || !host_data_unprivileged() ||
	    !host_data_track(inode) || !(inode->i_opflags & IOP_XATTR))
		return 0;
	return host_data_mark(idmap, dentry);
}

static bool host_data_marked(struct dentry *dentry, bool load)
{
	struct inode *inode = d_inode(dentry);
	int *state;
	ssize_t size;
	int cached;

	if (!host_data_track(inode) || !(inode->i_opflags & IOP_XATTR))
		return false;
	state = host_data_inode(inode);
	switch (READ_ONCE(*state)) {
	case HOST_DATA_MARKED:
		return true;
	case HOST_DATA_UNMARKED:
	case HOST_DATA_UNSUPPORTED:
		return false;
	}
	if (!load)
		return true;

	/* A marker from disk can only reduce the set of permitted readers. */
	size = __vfs_getxattr(dentry, inode, HOST_DATA_XATTR_NAME, NULL, 0);
	if (size >= 0)
		WRITE_ONCE(*state, HOST_DATA_MARKED);
	else if (size == -ENODATA || size == -EOPNOTSUPP)
		cmpxchg(state, HOST_DATA_UNKNOWN, HOST_DATA_UNMARKED);
	cached = READ_ONCE(*state);
	return cached != HOST_DATA_UNMARKED && cached != HOST_DATA_UNSUPPORTED;
}

static int host_data_read(struct file *file, bool load)
{
	const struct cred *cred = current_cred();
	const struct path *path = file_user_path(file);
	struct dentry *dentry = file_dentry(file);
	const char *cause = "untrusted_mount";

	if (__kuid_val(cred->euid) >= CONFIG_IRREVIA_FIRST_REGULAR_UID ||
	    !irrevia_cred_has_host_role(cred) ||
	    irrevia_cred_reads_untrusted(cred))
		return 0;
	if (!(READ_ONCE(path->mnt->mnt_flags) & MNT_UNTRUSTED_DATA) &&
	    !(READ_ONCE(file->f_path.mnt->mnt_flags) & MNT_UNTRUSTED_DATA)) {
		cause = "unprivileged_write";
		if (!host_data_marked(dentry, load)) {
			if (!load || !(dentry->d_flags & DCACHE_OP_REAL) ||
			    !host_data_marked(d_real(dentry, D_REAL_DATA), true))
				return 0;
		}
	}

	pr_notice_ratelimited("Irrevia Host Process Integrity: deny %s pid=%d file=%pD\n",
			      cause, task_tgid_nr(current), file);
	return -EACCES;
}

static int host_data_file_permission(struct file *file, int mask)
{
	if (mask & (MAY_READ | MAY_EXEC)) {
		int ret = host_data_read(file, true);

		if (ret)
			return ret;
	}

	return mask & (MAY_WRITE | MAY_APPEND) ? host_data_mark_file(file) : 0;
}

static int host_data_file_open(struct file *file, int mask)
{
	return mask & (MAY_READ | MAY_EXEC) ? host_data_read(file, true) : 0;
}

static int host_data_mmap(struct file *file, unsigned long reqprot,
			   unsigned long prot, unsigned long flags)
{
	int ret;

	if (!file)
		return 0;
	/*
	 * Check all file mappings. A later mprotect() can make a mapping
	 * readable. Mark writable-capable shared mappings before mmap_lock
	 * can be taken, even when the initial protections are read-only.
	 */
	ret = host_data_read(file, true);
	if (ret)
		return ret;
	return flags & MAP_SHARED ? host_data_mark_file(file) : 0;
}

static int host_data_mprotect(struct vm_area_struct *vma, unsigned long reqprot,
			       unsigned long prot)
{
	struct file *file = vma->vm_file;
	struct inode *inode;
	int ret;

	if (!file)
		return 0;
	if (prot & (PROT_READ | PROT_EXEC)) {
		ret = host_data_read(file, false);
		if (ret)
			return ret;
	}
	if (!(prot & PROT_WRITE) || !(vma->vm_flags & VM_SHARED) ||
	    (vma->vm_flags & VM_WRITE) || !host_data_unprivileged())
		return 0;
	inode = file_inode(file);
	if (host_data_track(inode) && (inode->i_opflags & IOP_XATTR) &&
	    READ_ONCE(*host_data_inode(inode)) < HOST_DATA_UNSUPPORTED)
		return -EACCES;
	return 0;
}

static int host_data_removexattr(const struct mnt_idmap *idmap, struct dentry *dentry,
				 const char *name)
{
	return strcmp(name, HOST_DATA_XATTR_NAME) ? 0 : -EPERM;
}

static int host_data_setxattr(const struct mnt_idmap *idmap, struct dentry *dentry,
			      const char *name, const void *value, size_t size, int flags)
{
	if (strcmp(name, HOST_DATA_XATTR_NAME))
		return 0;
	/* Also permit filesystem copy-up of the positive marker. */
	return size == sizeof(host_data_version) &&
	       *(const u8 *)value == host_data_version ? 0 : -EPERM;
}

static void host_data_post_setxattr(struct dentry *dentry,
				    const char *name, const void *value, size_t size, int flags)
{
	struct inode *inode = d_inode(dentry);

	if (!strcmp(name, HOST_DATA_XATTR_NAME) && host_data_track(inode))
		WRITE_ONCE(*host_data_inode(inode), HOST_DATA_MARKED);
}

static struct security_hook_list host_data_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(inode_init_security, host_data_init_inode),
	LSM_HOOK_INIT(inode_setattr, host_data_inode_setattr),
	LSM_HOOK_INIT(inode_setxattr, host_data_setxattr),
	LSM_HOOK_INIT(inode_post_setxattr, host_data_post_setxattr),
	LSM_HOOK_INIT(inode_removexattr, host_data_removexattr),
	LSM_HOOK_INIT(file_post_open, host_data_file_open),
	LSM_HOOK_INIT(file_permission, host_data_file_permission),
	LSM_HOOK_INIT(mmap_file, host_data_mmap),
	LSM_HOOK_INIT(file_mprotect, host_data_mprotect),
};

void __init irrevia_host_data_init(const struct lsm_id *id)
{
	security_add_hooks(host_data_hooks, ARRAY_SIZE(host_data_hooks), id);
}
