/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ELF_RANDOMIZE_H
#define _ELF_RANDOMIZE_H

#include <linux/types.h>

#ifdef CONFIG_HARDENED_USER_ASLR
unsigned long stack_aslr_max_offset(unsigned long task_size, bool compat);
#else
static inline unsigned long stack_aslr_max_offset(unsigned long task_size,
						   bool compat)
{
	return 0;
}
#endif

#ifndef CONFIG_ARCH_HAS_ELF_RANDOMIZE
static inline unsigned long arch_mmap_rnd(void) { return 0; }
#else
extern unsigned long arch_mmap_rnd(void);
#endif

#endif
