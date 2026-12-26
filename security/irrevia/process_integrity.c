// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/acpi.h>
#include <linux/buildid.h>
#include <linux/cred.h>
#include <linux/dm-verity.h>
#include <linux/dmar.h>
#include <linux/efi.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/iommu.h>
#include <linux/irrevia_boot_integrity.h>
#include <linux/irrevia_integrity.h>
#include <linux/lsm_hooks.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pagemap.h>
#include <linux/perf_event.h>
#include <linux/panic.h>
#include <linux/pid_namespace.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/sched/user.h>
#include <linux/slab.h>
#include <linux/tpm.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>

#include <asm/cpufeature.h>

#include "permissions_grants.h"
#include "roles.h"

#define IRREVIA_REPORT_PROCESS_SCAN_LIMIT 4096

/* Earlier report ioctls copied a prefix of the current wire layout. */
#define IRREVIA_REPORT_LEGACY_V1_SIZE 3344
#define IRREVIA_REPORT_LEGACY_V2_SIZE 3376
#define IRREVIA_REPORT_LEGACY_IOCTL(size) \
	_IOC(_IOC_DIR(IRREVIA_INTEGRITY_REPORT), _IOC_TYPE(IRREVIA_INTEGRITY_REPORT), \
	     _IOC_NR(IRREVIA_INTEGRITY_REPORT), (size))

static bool process_integrity_active __ro_after_init;
static unsigned int firmware_dma_opt_in __ro_after_init;
static bool unconfined_dma_seen __read_mostly;

struct integrity_grant {
	const struct cred *cred;
	u64 expires;
	u64 generation;
	u64 policy;
	u64 account_generation;
};

struct integrity_snapshot_auth {
	u64 generation;
	u64 policy;
	u32 version;
};

static DEFINE_SPINLOCK(integrity_grant_lock);

static struct lsm_blob_sizes integrity_blobs __ro_after_init = {
	.lbs_task = sizeof(struct integrity_grant),
};

static const struct lsm_id process_integrity_lsmid = {
	.name = "irrevia_process_integrity",
	.id = LSM_ID_IRREVIA_PROCESS_INTEGRITY,
};

static_assert(offsetof(struct irrevia_integrity_report_v1, ipe_enforcing) ==
	      IRREVIA_REPORT_LEGACY_V1_SIZE);
static_assert(offsetof(struct irrevia_integrity_report_v1, firmware_dma_opt_in) ==
	      IRREVIA_REPORT_LEGACY_V2_SIZE);
static_assert(sizeof(struct irrevia_integrity_report_v1) == 3392);
static_assert(sizeof(struct irrevia_integrity_inventory_v1) == 12904);

void irrevia_integrity_note_unconfined_dma(void)
{
	if (!READ_ONCE(unconfined_dma_seen))
		WRITE_ONCE(unconfined_dma_seen, true);
}

static struct integrity_grant *integrity_task_grant(const struct task_struct *task)
{
	return task->security + integrity_blobs.lbs_task;
}

int irrevia_integrity_set_grant(struct task_struct *task, const struct cred *cred,
				const struct irrevia_broker_grant *request)
{
	struct irrevia_grants *grants = irrevia_cred_grants(cred);
	struct integrity_grant *grant;
	const struct cred *old;

	if (!process_integrity_active)
		return -EOPNOTSUPP;
	if (!thread_group_leader(task))
		return -EINVAL;
	if (!grants)
		return -ESTALE;
	grant = integrity_task_grant(task);
	scoped_guard(spinlock, &integrity_grant_lock) {
		if (READ_ONCE(task->real_cred) != cred ||
		    (READ_ONCE(task->flags) & PF_EXITING))
			return -ESTALE;
		old = grant->cred;
		grant->cred = request->expires_boottime_ns ? get_cred(cred) : NULL;
		grant->expires = request->expires_boottime_ns;
		grant->generation = request->grant_generation + 1;
		grant->policy = request->policy_generation;
		grant->account_generation = irrevia_grants_account_generation(grants);
	}
	if (old)
		put_cred(old);
	return 0;
}

static int integrity_snapshot_grant(const struct cred *cred, struct integrity_snapshot_auth *auth)
{
	struct irrevia_grants *grants = irrevia_cred_grants(cred);
	struct integrity_grant grant;

	if (!grants)
		return -EACCES;

	scoped_guard(rcu) {
		struct task_struct *leader = pid_task(task_tgid(current), PIDTYPE_TGID);

		if (!leader)
			return -ESRCH;
		guard(spinlock)(&integrity_grant_lock);
		grant = *integrity_task_grant(leader);
	}
	if (grant.cred != cred || grant.expires <= ktime_get_boottime_ns() ||
	    !grant.policy || grant.policy != irrevia_broker_generation() ||
	    grant.account_generation != irrevia_grants_account_generation(grants))
		return -EACCES;
	auth->generation = grant.generation;
	auth->policy = grant.policy;
	return 0;
}

static int integrity_snapshot_prepare(const struct cred *cred, void __user *argument,
				      u32 version, u32 legacy_version, size_t size,
				      struct integrity_snapshot_auth *auth)
{
	struct {
		u32 version;
		u32 flags;
	} request;
	int ret;

	ret = integrity_snapshot_grant(cred, auth);
	if (ret)
		return ret;
	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	if (request.flags || !request.version ||
	    (request.version != version && request.version != legacy_version))
		return -EINVAL;
	if (!current->mm)
		return -ENODATA;
	if (fault_in_safe_writeable(argument, size))
		return -EFAULT;
	if (atomic_cmpxchg(&cred->user->irrevia_integrity_report, 0, 1))
		return -EAGAIN;
	auth->version = request.version;
	return 0;
}

static int integrity_snapshot_recheck(const struct cred *cred,
				      const struct integrity_snapshot_auth *auth)
{
	struct integrity_snapshot_auth final;
	int ret;

	ret = integrity_snapshot_grant(cred, &final);
	if (ret)
		return ret;
	if (final.generation != auth->generation || final.policy != auth->policy)
		return -ESTALE;
	return 0;
}

static void integrity_task_free(struct task_struct *task)
{
	const struct cred *cred;

	if (!task->security)
		return;
	cred = integrity_task_grant(task)->cred;
	if (cred)
		put_cred(cred);
}

static unsigned int integrity_state(bool enabled)
{
	return enabled ? IRREVIA_INTEGRITY_ENABLED : IRREVIA_INTEGRITY_DISABLED;
}

static unsigned int __init integrity_firmware_dma_opt_in(void)
{
#ifdef CONFIG_ACPI
	struct acpi_table_header *table;
	unsigned int state = IRREVIA_INTEGRITY_UNKNOWN;

	if (!efi_enabled(EFI_BOOT))
		return IRREVIA_INTEGRITY_UNSUPPORTED;

	if (ACPI_SUCCESS(acpi_get_table(ACPI_SIG_DMAR, 0, &table))) {
		const struct acpi_table_dmar *dmar = (const void *)table;

		if (table->length >= sizeof(*dmar))
			state = integrity_state((dmar->flags & DMAR_PLATFORM_OPT_IN) &&
						!(dmar->flags & DMAR_REMAP_OPT_OUT));
		acpi_put_table(table);
	} else if (ACPI_SUCCESS(acpi_get_table(ACPI_SIG_IVRS, 0, &table))) {
		const struct acpi_table_ivrs *ivrs = (const void *)table;

		if (table->length >= sizeof(*ivrs))
			state = integrity_state(ivrs->info & ACPI_IVRS_DMA_REMAP_SUPPORT);
		acpi_put_table(table);
	}
	return state;
#else
	return IRREVIA_INTEGRITY_UNSUPPORTED;
#endif
}

static bool integrity_blocks_userspace_perf(void)
{
	return IS_ENABLED(CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT) &&
	       irrevia_boot_integrity_active();
}

static unsigned int integrity_enrollment_state(const struct task_struct *task)
{
	if (!IS_ENABLED(CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT))
		return IRREVIA_INTEGRITY_UNSUPPORTED;
	return integrity_state(task_exec_state_enrolled(task));
}

static unsigned int integrity_host_root(void)
{
	struct path root __free(path_put) = {};
	const struct super_block *sb;

	if (!userspace_init_fs)
		return IRREVIA_INTEGRITY_UNKNOWN;
	get_fs_root(userspace_init_fs, &root);
	sb = root.dentry->d_sb;
	return integrity_state(sb_rdonly(sb) && root.dentry == sb->s_root &&
			       dm_verity_bdev_has_locked_signature(sb->s_bdev));
}

static void integrity_tpm(struct irrevia_integrity_report_v1 *report)
{
#if IS_BUILTIN(CONFIG_TCG_TPM)
	struct tpm_chip *chip = tpm_default_chip();

	if (!chip)
		return;
	if (!tpm_try_get_ops(chip)) {
		report->tpm2 = integrity_state(chip->flags & TPM_CHIP_FLAG_TPM2);
		report->measured_boot_log = integrity_state(READ_ONCE(chip->log.bios_event_log));
		tpm_put_ops(chip);
	}
	put_device(&chip->dev);
#else
	report->tpm2 = IS_ENABLED(CONFIG_TCG_TPM) ? IRREVIA_INTEGRITY_UNKNOWN :
						  IRREVIA_INTEGRITY_UNSUPPORTED;
	report->measured_boot_log = report->tpm2;
#endif
}

static void integrity_collect_kernel(struct irrevia_integrity_report_v1 *report)
{
	strscpy(report->release, init_uts_ns.name.release, sizeof(report->release));
#if IS_ENABLED(CONFIG_STACKTRACE_BUILD_ID) || IS_ENABLED(CONFIG_VMCORE_INFO)
	static_assert(BUILD_ID_SIZE_MAX == IRREVIA_INTEGRITY_BUILD_ID_LEN);
	memcpy(report->build_id, vmlinux_build_id, sizeof(report->build_id));
#endif
	report->secure_boot = irrevia_integrity_secure_boot();
	report->boot_integrity = integrity_state(irrevia_boot_integrity_active());
	report->verified_host_root = integrity_host_root();
	report->lockdown = irrevia_integrity_lockdown();
	report->module_signatures = IS_ENABLED(CONFIG_MODULE_SIG) ?
		integrity_state(is_module_sig_enforced()) : IRREVIA_INTEGRITY_UNSUPPORTED;
	report->kexec_policy = irrevia_integrity_kexec();
	report->kernel_taint = get_taint();
	report->guest = boot_cpu_has(X86_FEATURE_HYPERVISOR) ?
		IRREVIA_INTEGRITY_ENABLED : IRREVIA_INTEGRITY_UNKNOWN;
	report->iommu_default_translation = IS_ENABLED(CONFIG_IOMMU_API) ?
		integrity_state(!iommu_default_passthrough()) : IRREVIA_INTEGRITY_UNSUPPORTED;
	report->interrupt_remapping = irrevia_integrity_irq_remapping();
	report->vfio_unsafe_noiommu = irrevia_integrity_vfio_noiommu();
	report->iommu_registered = irrevia_integrity_iommu_registered();
	report->flags |= IRREVIA_REPORT_DMA_INCOMPLETE;
	if (READ_ONCE(unconfined_dma_seen))
		report->flags |= IRREVIA_REPORT_UNCONFINED_DMA;
	integrity_tpm(report);
	irrevia_integrity_modules(report);
}

static pid_t integrity_process_pid(struct task_struct *task, const struct cred *cred,
				   const struct cred *caller, struct pid_namespace *ns)
{
	if (READ_ONCE(task->flags) & (PF_KTHREAD | PF_EXITING) ||
	    cred->user_ns != caller->user_ns || !uid_eq(cred->uid, caller->uid) ||
	    !uid_eq(cred->euid, caller->euid))
		return 0;
	return task_tgid_nr_ns(task, ns);
}

static void integrity_collect_processes(struct irrevia_integrity_report_v1 *report,
					const struct cred *caller)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct irrevia_integrity_process_v1 *record;
	struct task_struct *task;
	unsigned int scanned = 0;

	guard(rcu)();
	for_each_process(task) {
		pid_t nr;

		if (++scanned > IRREVIA_REPORT_PROCESS_SCAN_LIMIT)
			goto truncated;
		nr = integrity_process_pid(task, __task_cred(task), caller, ns);
		if (!nr)
			continue;
		if (report->process_count == IRREVIA_INTEGRITY_MAX_PROCESSES)
			goto truncated;
		record = &report->processes[report->process_count++];
		record->id = report->process_count;
		record->pid = nr;
		record->ptrace_observed =
			integrity_state(task_exec_state_ptrace_observed(task) > 0);
		record->enrolled = integrity_enrollment_state(task);
	}
	return;

truncated:
	report->flags |= IRREVIA_REPORT_PROCESSES_TRUNCATED;
}

static long integrity_report(void __user *argument, u32 version,
			     u32 legacy_version, size_t size)
{
	struct irrevia_integrity_report_v1 *report __free(kfree) = NULL;
	const struct cred *cred = current_cred();
	struct integrity_snapshot_auth auth;
	int ret;

	ret = integrity_snapshot_prepare(cred, argument, version, legacy_version,
					 size, &auth);
	if (ret)
		return ret;
	report = kzalloc_obj(*report, GFP_KERNEL_ACCOUNT);
	if (!report) {
		ret = -ENOMEM;
		goto out;
	}

	report->version = auth.version;
	report->capture_boottime_ns = ktime_get_boottime_ns();
	report->policy_generation = auth.policy;
	ret = irrevia_report_current_image(cred, report->caller_image_sha384);
	if (ret)
		goto out;
	report->ptrace_observed = integrity_state(task_exec_state_ptrace_observed(current) > 0);
	if (task_exec_state_observed(current))
		report->flags |= IRREVIA_REPORT_CALLER_OBSERVED;
	report->enrolled = integrity_enrollment_state(current);
	report->mdwe = integrity_state(mm_flags_test(MMF_HAS_MDWE, current->mm));
	report->deny_execstack_execmod_execheap =
		integrity_state(IS_ENABLED(CONFIG_DENY_EXECSTACK_EXECMOD_EXECHEAP));
	integrity_collect_kernel(report);
	integrity_collect_processes(report, cred);
	if (size >= IRREVIA_REPORT_LEGACY_V2_SIZE) {
		irrevia_integrity_ipe(report);
		report->enrollment_perf_gate = IRREVIA_INTEGRITY_UNSUPPORTED;
		if (IS_ENABLED(CONFIG_PERF_EVENTS))
			report->enrollment_perf_gate =
				integrity_state(integrity_blocks_userspace_perf());
		report->livepatch_active = irrevia_integrity_livepatch();
	}
	if (size == sizeof(*report)) {
		report->firmware_dma_opt_in = firmware_dma_opt_in;
		report->hsti_status = irrevia_efi_hsti_status;
	}

	ret = integrity_snapshot_recheck(cred, &auth);
	if (ret)
		goto out;
	report->captured_until_boottime_ns = ktime_get_boottime_ns();
	if (report->captured_until_boottime_ns - report->capture_boottime_ns > NSEC_PER_SEC)
		report->flags |= IRREVIA_REPORT_STALE;
	if (copy_to_user_nofault(argument, report, size))
		ret = -EFAULT;
out:
	atomic_set_release(&cred->user->irrevia_integrity_report, 0);
	return ret;
}

static int integrity_open(struct inode *inode, struct file *file)
{
	file->private_data = get_pid(task_tgid(current));
	return 0;
}

static int integrity_release(struct inode *inode, struct file *file)
{
	put_pid(file->private_data);
	return 0;
}

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
static void integrity_inventory_processes(struct irrevia_integrity_inventory_v1 *inventory,
					  const struct cred *caller)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct task_struct *task;
	unsigned int scanned = 0;

	guard(rcu)();
	for_each_process(task) {
		struct irrevia_inventory_process_v1 record = {};
		const struct cred *cred;

		if (++scanned > IRREVIA_REPORT_PROCESS_SCAN_LIMIT)
			goto truncated;
		cred = __task_cred(task);
		record.pid = integrity_process_pid(task, cred, caller, ns);
		if (!record.pid)
			continue;
		if (inventory->process_count == IRREVIA_INVENTORY_MAX_PROCESSES)
			goto truncated;
		get_task_comm(record.comm, task);
		if (!irrevia_report_current_image(cred, record.image_sha384))
			record.flags = IRREVIA_INVENTORY_IMAGE_KNOWN;
		if (__task_cred(task) != cred) {
			inventory->flags |= IRREVIA_INVENTORY_PROCESSES_INCOMPLETE;
			continue;
		}
		inventory->processes[inventory->process_count++] = record;
	}
	return;

truncated:
	inventory->flags |= IRREVIA_INVENTORY_PROCESSES_TRUNCATED;
}

#define inventory_from_module(inventory, collector) do { \
	typeof(collector) *collect = symbol_get(collector); \
	if (collect) { \
		collect(inventory); \
		symbol_put(collector); \
	} \
} while (0)

static void integrity_inventory_devices(struct irrevia_integrity_inventory_v1 *inventory)
{
	inventory->usb_state = IS_ENABLED(CONFIG_USB) ? IRREVIA_INTEGRITY_UNKNOWN :
						      IRREVIA_INTEGRITY_UNSUPPORTED;
	inventory->input_state = IS_ENABLED(CONFIG_INPUT) ? IRREVIA_INTEGRITY_UNKNOWN :
							   IRREVIA_INTEGRITY_UNSUPPORTED;
	inventory->firewire_state = IS_ENABLED(CONFIG_FIREWIRE) ? IRREVIA_INTEGRITY_UNKNOWN :
								 IRREVIA_INTEGRITY_UNSUPPORTED;
	inventory->thunderbolt_state = IS_ENABLED(CONFIG_USB4) ? IRREVIA_INTEGRITY_UNKNOWN :
							       IRREVIA_INTEGRITY_UNSUPPORTED;
#if IS_BUILTIN(CONFIG_USB)
	irrevia_integrity_usb_inventory(inventory);
#elif IS_MODULE(CONFIG_USB)
	inventory_from_module(inventory, irrevia_integrity_usb_inventory);
#endif
#if IS_BUILTIN(CONFIG_INPUT)
	irrevia_integrity_input_inventory(inventory);
#elif IS_MODULE(CONFIG_INPUT)
	inventory_from_module(inventory, irrevia_integrity_input_inventory);
#endif
#if IS_BUILTIN(CONFIG_FIREWIRE)
	irrevia_integrity_firewire_inventory(inventory);
#elif IS_MODULE(CONFIG_FIREWIRE)
	inventory_from_module(inventory, irrevia_integrity_firewire_inventory);
#endif
#if IS_BUILTIN(CONFIG_USB4)
	irrevia_integrity_thunderbolt_inventory(inventory);
#elif IS_MODULE(CONFIG_USB4)
	inventory_from_module(inventory, irrevia_integrity_thunderbolt_inventory);
#endif
	inventory->external_dma_state = IS_ENABLED(CONFIG_PCI) ?
		irrevia_integrity_iommu_registered() : IRREVIA_INTEGRITY_UNSUPPORTED;
	inventory->flags |= IRREVIA_INVENTORY_EXTERNAL_DMA_INCOMPLETE;
	if (READ_ONCE(unconfined_dma_seen))
		inventory->flags |= IRREVIA_INVENTORY_UNCONFINED_DMA;
}

static long integrity_inventory(void __user *argument)
{
	struct irrevia_integrity_inventory_v1 *inventory __free(kvfree) = NULL;
	const struct cred *cred = current_cred();
	struct integrity_snapshot_auth auth;
	int ret;

	if (!task_exec_state_enrolled(current))
		return -EACCES;
	ret = integrity_snapshot_prepare(cred, argument, IRREVIA_INVENTORY_VERSION,
					 0, sizeof(*inventory), &auth);
	if (ret)
		return ret;
	inventory = kvzalloc_obj(*inventory, GFP_KERNEL_ACCOUNT);
	if (!inventory) {
		ret = -ENOMEM;
		goto out;
	}
	inventory->version = IRREVIA_INVENTORY_VERSION;
	inventory->capture_boottime_ns = ktime_get_boottime_ns();
	inventory->policy_generation = auth.policy;
	integrity_inventory_processes(inventory, cred);
	integrity_inventory_devices(inventory);

	ret = integrity_snapshot_recheck(cred, &auth);
	if (ret)
		goto out;
	inventory->captured_until_boottime_ns = ktime_get_boottime_ns();
	if (inventory->captured_until_boottime_ns - inventory->capture_boottime_ns > NSEC_PER_SEC)
		inventory->flags |= IRREVIA_INVENTORY_STALE;
	if (copy_to_user_nofault(argument, inventory, sizeof(*inventory)))
		ret = -EFAULT;
out:
	atomic_set_release(&cred->user->irrevia_integrity_report, 0);
	return ret;
}

static int integrity_enroll(void __user *arg)
{
	struct irrevia_integrity_enroll_v1 request;

	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	if (request.version != IRREVIA_INTEGRITY_VERSION || request.flags)
		return -EINVAL;
	if (!irrevia_boot_integrity_active() || !task_no_new_privs(current))
		return -EACCES;
	if (task_exec_state_enrolled(current))
		return -EALREADY;
	if (task_exec_state_observed(current))
		return -EACCES;
	return irrevia_broker_enroll();
}
#endif

static long integrity_ioctl(struct file *file, unsigned int command, unsigned long arg)
{
	if (file->private_data != task_tgid(current) || file->f_cred != current_cred())
		return -EACCES;
	switch (command) {
	case IRREVIA_INTEGRITY_REPORT:
		/* The former version 3 used the same ioctl number and layout. */
		return integrity_report((void __user *)arg, IRREVIA_INTEGRITY_VERSION,
					3, _IOC_SIZE(command));
	case IRREVIA_REPORT_LEGACY_IOCTL(IRREVIA_REPORT_LEGACY_V1_SIZE):
		return integrity_report((void __user *)arg, 1, 0, _IOC_SIZE(command));
	case IRREVIA_REPORT_LEGACY_IOCTL(IRREVIA_REPORT_LEGACY_V2_SIZE):
		return integrity_report((void __user *)arg, 2, 0, _IOC_SIZE(command));
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	case IRREVIA_INTEGRITY_ENROLL:
		return integrity_enroll((void __user *)arg);
	case IRREVIA_INTEGRITY_INVENTORY:
		return integrity_inventory((void __user *)arg);
#endif
	default:
		return -ENOTTY;
	}
}

static const struct file_operations integrity_fops = {
	.open = integrity_open,
	.release = integrity_release,
	.unlocked_ioctl = integrity_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice integrity_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "irrevia-integrity",
	.mode = 0444,
	.fops = &integrity_fops,
};

static int __init integrity_device_init(void)
{
	if (!process_integrity_active)
		return 0;
	firmware_dma_opt_in = integrity_firmware_dma_opt_in();
	return misc_register(&integrity_device);
}
late_initcall(integrity_device_init);

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
static int integrity_ptrace_access(struct task_struct *task, unsigned int mode)
{
	return !same_thread_group(current, task) && task_exec_state_enrolled(task) ? -EACCES : 0;
}

#ifdef CONFIG_PERF_EVENTS
static int integrity_perf_open(int type)
{
	/*
	 * Some userspace events can sample any task scheduled on a CPU.
	 * Close that channel from boot so enrollment has no previous events
	 * or event file descriptors to audit.
	 */
	if (type == PERF_SECURITY_OPEN && integrity_blocks_userspace_perf())
		return -EACCES;
	return 0;
}
#endif
#endif

static struct security_hook_list integrity_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(task_free, integrity_task_free),
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	LSM_HOOK_INIT(ptrace_access_check, integrity_ptrace_access),
	LSM_HOOK_INIT(file_receive, irrevia_integrity_proc_receive),
#ifdef CONFIG_PERF_EVENTS
	LSM_HOOK_INIT(perf_event_open, integrity_perf_open),
#endif
#endif
};

static int __init process_integrity_init(void)
{
	security_add_hooks(integrity_hooks, ARRAY_SIZE(integrity_hooks), &process_integrity_lsmid);
	process_integrity_active = true;
	return 0;
}

DEFINE_LSM(irrevia_process_integrity) = {
	.id = &process_integrity_lsmid,
	.init = process_integrity_init,
	.blobs = &integrity_blobs,
};
