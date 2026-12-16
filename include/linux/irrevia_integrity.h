/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_IRREVIA_INTEGRITY_H
#define _LINUX_IRREVIA_INTEGRITY_H

#include <linux/kconfig.h>
#include <uapi/linux/irrevia.h>

struct task_struct;

#ifdef CONFIG_SECURITY_IRREVIA_HOST_INTEGRITY
bool irrevia_host_integrity_allows_process_vm(struct task_struct *task);
#else
static inline bool irrevia_host_integrity_allows_process_vm(struct task_struct *task)
{
	return true;
}
#endif

unsigned int irrevia_integrity_secure_boot(void);
unsigned int irrevia_integrity_lockdown(void);
extern u8 irrevia_efi_hsti_status;
void irrevia_integrity_usb_inventory(struct irrevia_integrity_inventory_v1 *inventory);
void irrevia_integrity_input_inventory(struct irrevia_integrity_inventory_v1 *inventory);
void irrevia_integrity_firewire_inventory(struct irrevia_integrity_inventory_v1 *inventory);
void irrevia_integrity_thunderbolt_inventory(struct irrevia_integrity_inventory_v1 *inventory);

#ifdef CONFIG_SECURITY_IPE
void irrevia_integrity_ipe(struct irrevia_integrity_report_v2 *report);
#else
static inline void irrevia_integrity_ipe(struct irrevia_integrity_report_v2 *report)
{
	report->ipe_enforcing = IRREVIA_INTEGRITY_UNSUPPORTED;
	report->ipe_policy_locked = IRREVIA_INTEGRITY_UNSUPPORTED;
}
#endif

#ifdef CONFIG_LIVEPATCH
unsigned int irrevia_integrity_livepatch(void);
#else
static inline unsigned int irrevia_integrity_livepatch(void)
{
	return IRREVIA_INTEGRITY_UNSUPPORTED;
}
#endif

struct file;

#ifdef CONFIG_PROC_FS
int irrevia_integrity_proc_receive(struct file *file);
#else
static inline int irrevia_integrity_proc_receive(struct file *file)
{
	return 0;
}
#endif

#ifdef CONFIG_MODULES
void irrevia_integrity_modules(struct irrevia_integrity_report_v1 *report);
#else
static inline void irrevia_integrity_modules(struct irrevia_integrity_report_v1 *report)
{
}
#endif

#ifdef CONFIG_KEXEC_CORE
unsigned int irrevia_integrity_kexec(void);
#else
static inline unsigned int irrevia_integrity_kexec(void)
{
	return IRREVIA_INTEGRITY_UNSUPPORTED;
}
#endif

#ifdef CONFIG_IOMMU_API
void irrevia_integrity_dma(struct irrevia_integrity_report_v1 *report);
void irrevia_integrity_external_dma(struct irrevia_integrity_inventory_v1 *inventory);
#else
static inline void irrevia_integrity_dma(struct irrevia_integrity_report_v1 *report)
{
	report->iommu_registered = IRREVIA_INTEGRITY_UNSUPPORTED;
}

static inline void irrevia_integrity_external_dma(struct irrevia_integrity_inventory_v1 *inventory)
{
	inventory->external_dma_state = IRREVIA_INTEGRITY_UNSUPPORTED;
}
#endif

#ifdef CONFIG_IRQ_REMAP
unsigned int irrevia_integrity_irq_remapping(void);
#else
static inline unsigned int irrevia_integrity_irq_remapping(void)
{
	return IRREVIA_INTEGRITY_UNSUPPORTED;
}
#endif

#if defined(CONFIG_VFIO_NOIOMMU) && IS_BUILTIN(CONFIG_VFIO)
unsigned int irrevia_integrity_vfio_noiommu(void);
#else
static inline unsigned int irrevia_integrity_vfio_noiommu(void)
{
	return IS_ENABLED(CONFIG_VFIO_NOIOMMU) ? IRREVIA_INTEGRITY_UNKNOWN :
					       IRREVIA_INTEGRITY_UNSUPPORTED;
}
#endif

#endif
