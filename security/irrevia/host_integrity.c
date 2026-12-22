// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/audit.h>
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/irrevia_integrity.h>
#include <linux/lsm_hooks.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/user_namespace.h>

#include "host_data.h"
#include "roles.h"

static bool host_integrity_enabled __ro_after_init;

static const struct lsm_id host_integrity_lsmid = {
	.name = "irrevia_host_integrity",
	.id = LSM_ID_IRREVIA_HOST_INTEGRITY,
};

static void host_integrity_log(const char *operation, struct task_struct *target,
			       int signal, bool allowed)
{
	const char *result = allowed ? "allow" : "deny";

	if (audit_enabled) {
		audit_log(audit_context(), GFP_ATOMIC, AUDIT_AVC,
			  "lsm=irrevia_host_integrity op=%s result=%s pid=%d target_pid=%d sig=%d",
			  operation, result, task_tgid_nr(current),
			  task_tgid_nr(target), signal);
	} else {
		pr_notice_ratelimited("Irrevia Host Process Integrity: %s %s pid=%d target_pid=%d sig=%d\n",
				      result, operation, task_tgid_nr(current),
				      task_tgid_nr(target), signal);
	}
}

static bool host_integrity_protects(struct task_struct *task)
{
	bool protects;

	rcu_read_lock();
	protects = irrevia_cred_has_host_role(__task_cred(task));
	rcu_read_unlock();
	return protects;
}

bool irrevia_host_integrity_allows_process_vm(struct task_struct *task)
{
	/* Check the target role under the same exec lock used to pin its mm. */
	lockdep_assert_held(&task->signal->exec_update_lock);
	if (!host_integrity_enabled || same_thread_group(current, task) ||
	    !host_integrity_protects(task))
		return true;

	host_integrity_log("process_vm_access", task, 0, false);
	return false;
}

static bool host_integrity_runsc_tracer(struct task_struct *tracer,
					struct task_struct *target)
{
#ifdef CONFIG_MSEAL_RUNSC_EXCEPTION
	const struct cred *cred;

	guard(rcu)();
	cred = __task_cred(tracer);
	if (cred->user_ns != &init_user_ns || !uid_eq(cred->euid, GLOBAL_ROOT_UID) ||
	    !cap_raised(cred->cap_effective, CAP_SYS_PTRACE) || task_tgid_nr(target) == 1 ||
	    !same_thread_group(tracer, rcu_dereference(target->real_parent)))
		return false;

	return task_exec_state_rcu(tracer)->verified_runsc;
#else
	return false;
#endif
}

static int host_integrity_ptrace_access(struct task_struct *target, unsigned int mode)
{
	if (same_thread_group(current, target) || !host_integrity_protects(target))
		return 0;
	if ((mode & PTRACE_MODE_ATTACH) && host_integrity_runsc_tracer(current, target)) {
		host_integrity_log("runsc_ptrace", target, 0, true);
		return 0;
	}
	host_integrity_log("ptrace_access", target, 0, false);
	return -EACCES;
}

static int host_integrity_ptrace_traceme(struct task_struct *parent)
{
	if (!irrevia_cred_has_host_role(current_cred()))
		return 0;
	if (host_integrity_runsc_tracer(parent, current)) {
		host_integrity_log("runsc_ptrace", current, 0, true);
		return 0;
	}
	host_integrity_log("ptrace_traceme", current, 0, false);
	return -EACCES;
}

int irrevia_host_integrity_check_exec(const struct linux_binprm *bprm)
{
	if (!host_integrity_enabled || !(bprm->unsafe & LSM_UNSAFE_PTRACE))
		return 0;
	scoped_guard(rcu) {
		struct task_struct *tracer = ptrace_parent(current);

		if (tracer && host_integrity_runsc_tracer(tracer, current))
			return 0;
	}
	host_integrity_log("traced_role_exec", current, 0, false);
	return -EACCES;
}

static bool host_integrity_supervises(struct task_struct *target, int signal)
{
	struct task_struct *parent;
	bool child;

	if (task_tgid_nr(current) != 1 ||
	    !irrevia_cred_has_host_role(current_cred()))
		return false;
	if (signal != SIGTERM && signal != SIGKILL &&
	    signal != SIGSTOP && signal != SIGCONT)
		return false;

	rcu_read_lock();
	parent = rcu_dereference(target->real_parent);
	child = same_thread_group(current, parent);
	rcu_read_unlock();
	return child;
}

static int host_integrity_task_kill(struct task_struct *target,
				    struct kernel_siginfo *info, int signal,
				    const struct cred *cred)
{
	bool allowed;

	if (!signal || (!cred && same_thread_group(current, target)) ||
	    !host_integrity_protects(target))
		return 0;
	allowed = !cred && host_integrity_supervises(target, signal);
	host_integrity_log("signal", target, signal, allowed);
	return allowed ? 0 : -EACCES;
}

static struct security_hook_list host_integrity_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(ptrace_access_check, host_integrity_ptrace_access),
	LSM_HOOK_INIT(ptrace_traceme, host_integrity_ptrace_traceme),
	LSM_HOOK_INIT(task_kill, host_integrity_task_kill),
};

static int __init host_integrity_init(void)
{
	security_add_hooks(host_integrity_hooks, ARRAY_SIZE(host_integrity_hooks),
			   &host_integrity_lsmid);
	irrevia_host_data_init(&host_integrity_lsmid);
	host_integrity_enabled = true;
	return 0;
}

static int __init host_integrity_check_stack(void)
{
	if (!host_integrity_enabled)
		pr_warn("Irrevia Host Process Integrity is absent from the LSM stack\n");
	return 0;
}
late_initcall_sync(host_integrity_check_stack);

DEFINE_LSM(irrevia_host_integrity) = {
	.id = &host_integrity_lsmid,
	.init = host_integrity_init,
#ifdef CONFIG_SECURITY_IRREVIA_HOST_DATA_INTEGRITY
	.blobs = &irrevia_host_data_blobs,
#endif
};
