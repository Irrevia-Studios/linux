/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_IRREVIA_BOOT_INTEGRITY_H
#define _LINUX_IRREVIA_BOOT_INTEGRITY_H

#include <linux/types.h>

#ifdef CONFIG_SECURITY_IRREVIA_BOOT_INTEGRITY
bool irrevia_boot_integrity_active(void);
#else
static inline bool irrevia_boot_integrity_active(void)
{
	return false;
}
#endif

#endif
