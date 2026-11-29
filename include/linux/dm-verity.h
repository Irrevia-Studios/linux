/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_DM_VERITY_H
#define _LINUX_DM_VERITY_H

#include <linux/types.h>

struct block_device;

bool dm_verity_bdev_is_verified(struct block_device *bdev);

#endif /* _LINUX_DM_VERITY_H */
