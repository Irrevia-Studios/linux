// SPDX-License-Identifier: GPL-2.0

#include <linux/buildid.h>
#include <linux/cred.h>
#include <linux/dm-verity.h>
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

#include "roles.h"

#define IRREVIA_REPORT_PROCESS_SCAN_LIMIT 4096

static bool process_integrity_active __ro_after_init;

struct integrity_grant {
	const struct cred *cred;
	u64 expires;
	u64 generation;
	u64 policy;
};

static DEFINE_SPINLOCK(integrity_grant_lock);

static struct lsm_blob_sizes integrity_blobs __ro_after_init = {
	.lbs_task = sizeof(struct integrity_grant),
};

static const struct lsm_id process_integrity_lsmid = {
	.name = "irrevia_process_integrity",
	.id = LSM_ID_IRREVIA_PROCESS_INTEGRITY,
};

static_assert(sizeof(struct irrevia_integrity_report_v1) == 3344);
static_assert(sizeof(struct irrevia_integrity_report_v2) == 3376);

static struct integrity_grant *integrity_task_grant(const struct task_struct *task)
{
	return task->security + integrity_blobs.lbs_task;
}

int irrevia_integrity_set_grant(struct task_struct *task, const struct cred *cred,
				const struct irrevia_broker_grant *request)
{
	struct integrity_grant *grant;
	const struct cred *old;

	if (!process_integrity_active)
		return -EOPNOTSUPP;
	if (!thread_group_leader(task))
		return -EINVAL;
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
	}
	if (old)
		put_cred(old);
	return 0;
}

static int integrity_snapshot_grant(const struct cred *cred, u64 *generation, u64 *policy)
{
	struct integrity_grant grant;

	scoped_guard(rcu) {
		struct task_struct *leader = pid_task(task_tgid(current), PIDTYPE_TGID);

		if (!leader)
			return -ESRCH;
		guard(spinlock)(&integrity_grant_lock);
		grant = *integrity_task_grant(leader);
	}
	if (grant.cred != cred || grant.expires <= ktime_get_boottime_ns() ||
	    !grant.policy || grant.policy != irrevia_broker_generation())
		return -EACCES;
	*generation = grant.generation;
	*policy = grant.policy;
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
	integrity_tpm(report);
	irrevia_integrity_dma(report);
	irrevia_integrity_modules(report);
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
		const struct cred *cred;
		struct pid *pid;
		pid_t nr;

		if (++scanned > IRREVIA_REPORT_PROCESS_SCAN_LIMIT)
			goto truncated;
		if (READ_ONCE(task->flags) & (PF_KTHREAD | PF_EXITING))
			continue;
		cred = __task_cred(task);
		if (cred->user_ns != caller->user_ns ||
		    !uid_eq(cred->uid, caller->uid) ||
		    !uid_eq(cred->euid, caller->euid))
			continue;
		pid = get_task_pid(task, PIDTYPE_TGID);
		nr = pid_nr_ns(pid, ns);
		put_pid(pid);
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

static long integrity_report(void __user *argument, bool extended)
{
	struct irrevia_integrity_report_v2 *snapshot __free(kfree) = NULL;
	struct irrevia_integrity_report_v1 *report;
	size_t size = extended ? sizeof(*snapshot) : sizeof(*report);
	u32 version = extended ? IRREVIA_INTEGRITY_VERSION_2 : IRREVIA_INTEGRITY_VERSION;
	struct {
		u32 version;
		u32 flags;
	} request;
	const struct cred *cred = current_cred();
	u64 generation, policy, final_generation, final_policy;
	int ret;

	ret = integrity_snapshot_grant(cred, &generation, &policy);
	if (ret)
		return ret;
	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	if (request.version != version || request.flags)
		return -EINVAL;
	if (!current->mm)
		return -ENODATA;
	if (fault_in_safe_writeable(argument, size))
		return -EFAULT;

	if (atomic_cmpxchg(&cred->user->irrevia_integrity_report, 0, 1))
		return -EAGAIN;
	snapshot = kzalloc_obj(*snapshot, GFP_KERNEL_ACCOUNT);
	if (!snapshot) {
		ret = -ENOMEM;
		goto out;
	}

	report = &snapshot->v1;
	report->version = version;
	report->capture_boottime_ns = ktime_get_boottime_ns();
	report->policy_generation = policy;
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
	if (extended) {
		irrevia_integrity_ipe(snapshot);
		snapshot->enrollment_perf_gate = IRREVIA_INTEGRITY_UNSUPPORTED;
		if (IS_ENABLED(CONFIG_PERF_EVENTS))
			snapshot->enrollment_perf_gate =
				integrity_state(integrity_blocks_userspace_perf());
		snapshot->livepatch_active = irrevia_integrity_livepatch();
	}

	ret = integrity_snapshot_grant(cred, &final_generation, &final_policy);
	if (ret)
		goto out;
	if (generation != final_generation || policy != final_policy) {
		ret = -ESTALE;
		goto out;
	}
	report->captured_until_boottime_ns = ktime_get_boottime_ns();
	if (report->captured_until_boottime_ns - report->capture_boottime_ns > NSEC_PER_SEC)
		report->flags |= IRREVIA_REPORT_STALE;
	if (copy_to_user_nofault(argument, snapshot, size))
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
		return integrity_report((void __user *)arg, false);
	case IRREVIA_INTEGRITY_REPORT_V2:
		return integrity_report((void __user *)arg, true);
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	case IRREVIA_INTEGRITY_ENROLL:
		return integrity_enroll((void __user *)arg);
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
	return process_integrity_active ? misc_register(&integrity_device) : 0;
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
