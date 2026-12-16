// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2020-2024 Microsoft Corporation. All rights reserved.
 */
#include <linux/init.h>
#include <linux/irrevia_integrity.h>
#include <uapi/linux/lsm.h>

#include "ipe.h"
#include "eval.h"
#include "hooks.h"

extern const char *const ipe_boot_policy;
bool ipe_enabled;

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
void irrevia_integrity_ipe(struct irrevia_integrity_report_v2 *report)
{
	bool active = ipe_enabled && rcu_access_pointer(ipe_active_policy);

	report->ipe_enforcing = active && READ_ONCE(enforce) ?
		IRREVIA_INTEGRITY_ENABLED : IRREVIA_INTEGRITY_DISABLED;
	report->ipe_policy_locked = active && READ_ONCE(ipe_policy_locked) ?
		IRREVIA_INTEGRITY_ENABLED : IRREVIA_INTEGRITY_DISABLED;
}
#endif

static struct lsm_blob_sizes ipe_blobs __ro_after_init = {
	.lbs_superblock = sizeof(struct ipe_superblock),
#ifdef CONFIG_IPE_PROP_DM_VERITY
	.lbs_bdev = sizeof(struct ipe_bdev),
#endif /* CONFIG_IPE_PROP_DM_VERITY */
#ifdef CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG
	.lbs_inode = sizeof(struct ipe_inode),
#endif /* CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG */
};

static const struct lsm_id ipe_lsmid = {
	.name = "ipe",
	.id = LSM_ID_IPE,
};

struct ipe_superblock *ipe_sb(const struct super_block *sb)
{
	return sb->s_security + ipe_blobs.lbs_superblock;
}

#ifdef CONFIG_IPE_PROP_DM_VERITY
struct ipe_bdev *ipe_bdev(struct block_device *b)
{
	return b->bd_security + ipe_blobs.lbs_bdev;
}
#endif /* CONFIG_IPE_PROP_DM_VERITY */

#ifdef CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG
struct ipe_inode *ipe_inode(const struct inode *inode)
{
	return inode->i_security + ipe_blobs.lbs_inode;
}
#endif /* CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG */

static struct security_hook_list ipe_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(bprm_check_security, ipe_bprm_check_security),
	LSM_HOOK_INIT(bprm_creds_for_exec, ipe_bprm_creds_for_exec),
	LSM_HOOK_INIT(mmap_file, ipe_mmap_file),
	LSM_HOOK_INIT(file_mprotect, ipe_file_mprotect),
	LSM_HOOK_INIT(kernel_read_file, ipe_kernel_read_file),
	LSM_HOOK_INIT(kernel_module_admission, ipe_kernel_module_admission),
	LSM_HOOK_INIT(kernel_load_data, ipe_kernel_load_data),
	LSM_HOOK_INIT(initramfs_populated, ipe_unpack_initramfs),
#ifdef CONFIG_IPE_PROP_DM_VERITY
	LSM_HOOK_INIT(bdev_free_security, ipe_bdev_free_security),
	LSM_HOOK_INIT(bdev_setintegrity, ipe_bdev_setintegrity),
#endif /* CONFIG_IPE_PROP_DM_VERITY */
#ifdef CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG
	LSM_HOOK_INIT(inode_setintegrity, ipe_inode_setintegrity),
#endif /* CONFIG_IPE_PROP_FS_VERITY_BUILTIN_SIG */
};

/**
 * ipe_init() - Entry point of IPE.
 *
 * This is called at LSM init, which happens occurs early during kernel
 * start up. During this phase, IPE registers its hooks and loads the
 * builtin boot policy.
 *
 * Return:
 * * %0		- OK
 * * %-ENOMEM	- Out of memory (OOM)
 */
static int __init ipe_init(void)
{
	struct ipe_policy *p = NULL;

	security_add_hooks(ipe_hooks, ARRAY_SIZE(ipe_hooks), &ipe_lsmid);
	ipe_enabled = true;

	if (IS_ENABLED(CONFIG_SECURITY_IPE_LOCKDOWN) &&
	    (!ipe_boot_policy || !*ipe_boot_policy || !rodata_enabled))
		panic("IPE lockdown requires an embedded policy and kernel read-only data");

	if (ipe_boot_policy) {
		p = ipe_new_policy(ipe_boot_policy, strlen(ipe_boot_policy),
				   NULL, 0);
		if (IS_ERR(p)) {
			if (IS_ENABLED(CONFIG_SECURITY_IPE_LOCKDOWN))
				panic("IPE lockdown: failed to parse boot policy (%ld)",
				      PTR_ERR(p));
			return PTR_ERR(p);
		}

		if (IS_ENABLED(CONFIG_SECURITY_IPE_LOCKDOWN)) {
			const struct ipe_policy *sealed = ipe_seal_boot_policy(p);

			if (IS_ERR(sealed))
				panic("IPE lockdown: failed to seal boot policy (%ld)",
				      PTR_ERR(sealed));
			ipe_free_policy(p);
			rcu_assign_pointer(ipe_active_policy, sealed);
		} else {
			rcu_assign_pointer(ipe_active_policy, p);
		}
	}

	return 0;
}

#ifdef CONFIG_SECURITY_IPE_LOCKDOWN
static int __init ipe_check_lockdown_stack(void)
{
	if (!ipe_enabled)
		panic("IPE lockdown requires IPE in the active LSM stack");

	return 0;
}
early_initcall(ipe_check_lockdown_stack);
#endif

DEFINE_LSM(ipe) = {
	.id = &ipe_lsmid,
	.init = ipe_init,
	.blobs = &ipe_blobs,
	.initcall_fs = ipe_init_securityfs,
};
