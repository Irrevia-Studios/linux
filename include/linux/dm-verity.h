/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_DM_VERITY_H
#define _LINUX_DM_VERITY_H

#include <linux/types.h>

struct block_device;
struct super_block;

bool dm_verity_bdev_is_verified(struct block_device *bdev);

#ifdef CONFIG_INTEGRITY_DM_VERITY
bool dm_verity_bdev_pin_mount(struct block_device *bdev);
void dm_verity_bdev_unpin_mount(struct block_device *bdev);
bool dm_verity_sb_is_authenticated(const struct super_block *sb);
#else
static inline bool dm_verity_sb_is_authenticated(const struct super_block *sb)
{
	return false;
}
#endif

struct dm_verity_root_hash {
	const char *algorithm;
	const u8 *hash;
	unsigned int size;
};

#ifdef CONFIG_SECURITY_IRREVIA_VERIFIED_ROOT
int dm_verity_bdev_check_root(struct block_device *bdev,
			      const struct dm_verity_root_hash *root);
#endif

#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
bool dm_verity_bdev_has_locked_signature(struct block_device *bdev);
#endif

#if IS_BUILTIN(CONFIG_DM_VERITY) && \
	(defined(CONFIG_SECURITY_IRREVIA_TEP) || defined(CONFIG_SECURITY_IRREVIA_VERIFIED_ROOT))
bool dm_verity_bdev_has_locked_integrity(struct block_device *bdev);
#else
static inline bool dm_verity_bdev_has_locked_integrity(struct block_device *bdev)
{
	return false;
}
#endif

#endif /* _LINUX_DM_VERITY_H */
