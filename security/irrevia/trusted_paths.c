// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/dm-verity.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/lsm_hooks.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/user_namespace.h>
#include <linux/xattr.h>
#include <uapi/linux/romfs_fs.h>

#define TEP_MAX_UIDS 64
#define TEP_PRIVILEGED_UID_MAX 1000

enum tep_history {
	TEP_HISTORY_UNKNOWN,
	TEP_HISTORY_CLEAN,
	TEP_HISTORY_EXPOSED,
};

static struct lsm_blob_sizes tep_blobs __ro_after_init = {
	.lbs_inode = sizeof(int),
	.lbs_superblock = sizeof(bool),
};

static kuid_t tep_owner_uids[TEP_MAX_UIDS] __ro_after_init;
static unsigned int tep_owner_count __ro_after_init;
static bool tep_enabled __ro_after_init;

static const struct lsm_id tep_lsmid = {
	.name = "irrevia_tep",
	.id = LSM_ID_IRREVIA_TEP,
};

static bool tep_owner_allowed(kuid_t uid)
{
	unsigned int i;

	if (uid_eq(uid, GLOBAL_ROOT_UID))
		return true;
	for (i = 0; i < tep_owner_count; i++) {
		if (uid_eq(uid, tep_owner_uids[i]))
			return true;
	}
	return false;
}

static int __init tep_parse_owners(void)
{
	const char *config = CONFIG_IRREVIA_TEP_OWNER_UIDS;
	char *copy, *next, *token;
	int ret = 0;

	if (!*config)
		return 0;
	copy = kstrdup(config, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	next = copy;
	while ((token = strsep(&next, ","))) {
		unsigned int uid;

		if (tep_owner_count == TEP_MAX_UIDS || kstrtouint(token, 10, &uid) ||
		    uid > TEP_PRIVILEGED_UID_MAX) {
			ret = -EINVAL;
			break;
		}
		tep_owner_uids[tep_owner_count++] = KUIDT_INIT(uid);
	}
	kfree(copy);
	return ret;
}

static bool tep_privileged_writer(const struct cred *cred)
{
	return cred->user_ns == &init_user_ns &&
	       __kuid_val(cred->euid) <= TEP_PRIVILEGED_UID_MAX &&
	       __kuid_val(cred->fsuid) <= TEP_PRIVILEGED_UID_MAX;
}

static int *tep_inode_history(const struct inode *inode)
{
	return inode->i_security + tep_blobs.lbs_inode;
}

static void tep_record_exposure(struct inode *inode)
{
	if (S_ISREG(READ_ONCE(inode->i_mode)) && inode->i_security)
		WRITE_ONCE(*tep_inode_history(inode), TEP_HISTORY_EXPOSED);
}

static bool tep_inode_permissions_safe(struct inode *inode)
{
	kuid_t owner = READ_ONCE(inode->i_uid);

	return tep_owner_allowed(owner) && irrevia_tep_inode_allowed(inode, owner);
}

static int tep_inode_init_security(struct inode *inode, struct inode *dir,
				   const struct qstr *qstr, struct xattr *xattrs,
				   int *xattr_count)
{
	if (!S_ISREG(inode->i_mode))
		return -EOPNOTSUPP;
	if (tep_privileged_writer(current_cred()) && tep_inode_permissions_safe(inode))
		cmpxchg(tep_inode_history(inode), TEP_HISTORY_UNKNOWN, TEP_HISTORY_CLEAN);
	else
		tep_record_exposure(inode);
	return -EOPNOTSUPP;
}

static void tep_inode_post_setattr(const struct mnt_idmap *idmap, struct dentry *dentry,
				   int valid)
{
	struct inode *inode = d_inode(dentry);

	if ((valid & (ATTR_UID | ATTR_GID | ATTR_MODE)) && !tep_inode_permissions_safe(inode))
		tep_record_exposure(inode);
	if ((valid & ATTR_SIZE) && !tep_privileged_writer(current_cred()))
		tep_record_exposure(inode);
}

#ifdef CONFIG_FS_POSIX_ACL
static void tep_inode_post_acl(struct dentry *dentry, const char *name)
{
	struct inode *inode = d_inode(dentry);

	if (!strcmp(name, XATTR_NAME_POSIX_ACL_ACCESS) && !tep_inode_permissions_safe(inode))
		tep_record_exposure(inode);
}

static void tep_inode_post_set_acl(struct dentry *dentry, const char *name,
				   struct posix_acl *acl)
{
	tep_inode_post_acl(dentry, name);
}

static void tep_inode_post_remove_acl(const struct mnt_idmap *idmap,
				      struct dentry *dentry, const char *name)
{
	tep_inode_post_acl(dentry, name);
}
#endif

static int tep_receive_file(struct file *file)
{
	if ((file->f_mode & FMODE_WRITE) && !tep_privileged_writer(current_cred()))
		tep_record_exposure(file_inode(file));
	return 0;
}

static int tep_file_write_access(struct file *file, int mask)
{
	if (mask & (MAY_WRITE | MAY_APPEND))
		tep_receive_file(file);
	return 0;
}

static int tep_inherit_file(const void *unused, struct file *file, unsigned int fd)
{
	if (file->f_mode & FMODE_WRITE)
		tep_record_exposure(file_inode(file));
	return 0;
}

static void tep_inherit_writers(void)
{
	struct mm_struct *mm = current->mm;

	if (current->files)
		iterate_fd(current->files, 0, tep_inherit_file, NULL);
	if (mm) {
		struct vm_area_struct *vma;

		VMA_ITERATOR(vmi, mm, 0);

		mmap_read_lock(mm);
		for_each_vma(vmi, vma) {
			vm_flags_t flags = vma->vm_flags;

			if (vma->vm_file &&
			    (flags & (VM_SHARED | VM_MAYWRITE)) == (VM_SHARED | VM_MAYWRITE))
				tep_record_exposure(file_inode(vma->vm_file));
		}
		mmap_read_unlock(mm);
	}
}

static int tep_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
	if (tep_privileged_writer(old) && !tep_privileged_writer(new))
		tep_inherit_writers();
	return 0;
}

static int tep_userns_create(const struct cred *cred)
{
	if (tep_privileged_writer(current_cred()))
		tep_inherit_writers();
	return 0;
}

static int tep_exec_creds(struct linux_binprm *bprm, const struct file *file)
{
	if (tep_privileged_writer(current_cred()) && !tep_privileged_writer(bprm->cred) &&
	    current->files)
		iterate_fd(current->files, 0, tep_inherit_file, NULL);
	return 0;
}

static bool *tep_super_locked(const struct super_block *sb)
{
	return sb->s_security + tep_blobs.lbs_superblock;
}

void irrevia_tep_set_bdev(struct super_block *sb)
{
	if (tep_enabled)
		WRITE_ONCE(*tep_super_locked(sb), dm_verity_bdev_has_locked_integrity(sb->s_bdev));
}

static bool tep_history_clean(const struct inode *inode)
{
	const struct super_block *sb = inode->i_sb;
	int history = READ_ONCE(*tep_inode_history(inode));

	if (history == TEP_HISTORY_EXPOSED)
		return false;
	if (history == TEP_HISTORY_CLEAN)
		return true;
	if (!sb_rdonly(sb) || (sb->s_iflags & SB_I_EXTERNAL_DATA))
		return false;

	/* Only accept files whose data is covered by the original block device. */
	switch (sb->s_magic) {
	case EXT4_SUPER_MAGIC:
	case EROFS_SUPER_MAGIC_V1:
	case SQUASHFS_MAGIC:
	case ROMFS_MAGIC:
		return READ_ONCE(*tep_super_locked(sb));
	default:
		return false;
	}
}

static int tep_file_check(const struct file *file)
{
	const struct cred *cred = current_cred();
	struct inode *inode;
	kuid_t owner;

	if (!file)
		return 0;
	if (cred->user_ns == &init_user_ns && uid_eq(cred->euid, GLOBAL_ROOT_UID) &&
	    uid_eq(cred->fsuid, GLOBAL_ROOT_UID))
		return 0;
	inode = file_inode(file);
	owner = READ_ONCE(inode->i_uid);
	if (!S_ISREG(READ_ONCE(inode->i_mode)) || !tep_owner_allowed(owner) ||
	    !inode->i_security || !tep_history_clean(inode))
		return -EACCES;
	if (!tep_privileged_writer(cred) && cred->user_ns == &init_user_ns &&
	    (cap_raised(cred->cap_permitted, CAP_DAC_OVERRIDE) ||
	     cap_raised(cred->cap_permitted, CAP_FOWNER) ||
	     cap_raised(cred->cap_permitted, CAP_CHOWN)))
		return -EACCES;
	return irrevia_tep_path_allowed(&file->f_path, owner) ? 0 : -EACCES;
}

static int tep_check_only(struct linux_binprm *bprm)
{
	return bprm->is_check ? tep_file_check(bprm->file) : 0;
}

static int tep_check_exec(struct linux_binprm *bprm)
{
	return tep_file_check(bprm->file);
}

static int tep_check_interp(struct linux_binprm *bprm, struct file *file)
{
	return tep_file_check(file);
}

static int tep_mmap(struct file *file, unsigned long reqprot,
		    unsigned long prot, unsigned long flags)
{
	if (file && (prot & PROT_WRITE) && (flags & MAP_SHARED) &&
	    !tep_privileged_writer(current_cred()))
		tep_record_exposure(file_inode(file));
	return prot & PROT_EXEC ? tep_file_check(file) : 0;
}

static int tep_mprotect(struct vm_area_struct *vma, unsigned long reqprot,
			unsigned long prot)
{
	if (vma->vm_file && (prot & PROT_WRITE) && (vma->vm_flags & VM_SHARED) &&
	    !tep_privileged_writer(current_cred()))
		tep_record_exposure(file_inode(vma->vm_file));
	return prot & PROT_EXEC ? tep_file_check(vma->vm_file) : 0;
}

static struct security_hook_list tep_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(inode_init_security, tep_inode_init_security),
	LSM_HOOK_INIT(inode_post_setattr, tep_inode_post_setattr),
#ifdef CONFIG_FS_POSIX_ACL
	LSM_HOOK_INIT(inode_post_set_acl, tep_inode_post_set_acl),
	LSM_HOOK_INIT(inode_post_remove_acl, tep_inode_post_remove_acl),
#endif
	LSM_HOOK_INIT(file_post_open, tep_file_write_access),
	LSM_HOOK_INIT(file_permission, tep_file_write_access),
	LSM_HOOK_INIT(file_receive, tep_receive_file),
	LSM_HOOK_INIT(task_fix_setuid, tep_task_fix_setuid),
	LSM_HOOK_INIT(userns_create, tep_userns_create),
	LSM_HOOK_INIT(bprm_creds_for_exec, tep_check_only),
	LSM_HOOK_INIT(bprm_check_security, tep_check_exec),
	LSM_HOOK_INIT(bprm_check_interp, tep_check_interp),
	LSM_HOOK_INIT(bprm_creds_from_file, tep_exec_creds),
	LSM_HOOK_INIT(mmap_file, tep_mmap),
	LSM_HOOK_INIT(file_mprotect, tep_mprotect),
};

static int __init tep_init(void)
{
	int ret;

	ret = tep_parse_owners();
	if (ret)
		panic("Irrevia TEP owner UID configuration rejected (%d)", ret);
	security_add_hooks(tep_hooks, ARRAY_SIZE(tep_hooks), &tep_lsmid);
	tep_enabled = true;
	return 0;
}

DEFINE_LSM(irrevia_tep) = {
	.id = &tep_lsmid,
	.init = tep_init,
	.blobs = &tep_blobs,
};
