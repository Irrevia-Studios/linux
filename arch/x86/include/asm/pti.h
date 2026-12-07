/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PTI_H
#define _ASM_X86_PTI_H
#ifndef __ASSEMBLER__

#ifdef CONFIG_MITIGATION_PAGE_TABLE_ISOLATION
extern void pti_init(void);
extern void pti_check_boottime_disable(void);
extern void pti_finalize(void);
#else
static inline void pti_check_boottime_disable(void) { }
#endif

#ifdef CONFIG_MITIGATION_PTI_PREFER_LASS
extern bool pti_requires_lass;
extern void pti_check_fred(void);
#else
#define pti_requires_lass false
static inline void pti_check_fred(void) { }
#endif

#if defined(CONFIG_X86_64) && defined(CONFIG_MITIGATION_PAGE_TABLE_ISOLATION)
#include <asm-generic/sections.h>

extern unsigned long pti_entry_base;
extern char __entry_text_code_end[];
extern char ret_from_fork_iret[];
extern char swapgs_restore_regs_and_return_to_usermode[];

void pti_init_entry_text(void);
void idt_setup_pti(void);

static __always_inline unsigned long pti_entry_addr(unsigned long addr)
{
	unsigned long offset = addr - (unsigned long)__entry_text_start;

	if (pti_entry_base && offset < __entry_text_end - __entry_text_start)
		return pti_entry_base + offset;
	return addr;
}

static __always_inline unsigned long pti_entry_ip(unsigned long ip)
{
	unsigned long offset = ip - pti_entry_base;

	if (pti_entry_base && offset < __entry_text_end - __entry_text_start)
		return (unsigned long)__entry_text_start + offset;
	return ip;
}
#else
static inline void pti_init_entry_text(void) { }

static __always_inline unsigned long pti_entry_addr(unsigned long addr)
{
	return addr;
}

static __always_inline unsigned long pti_entry_ip(unsigned long ip)
{
	return ip;
}
#endif

#endif /* __ASSEMBLER__ */
#endif /* _ASM_X86_PTI_H */
