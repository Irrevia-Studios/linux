// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Christian Brauner <brauner@kernel.org> */
#include <linux/fdtable.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/coredump.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/user_namespace.h>

static struct kmem_cache *task_exec_state_cachep __ro_after_init;

#ifdef CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE
/* Leaf lock shared by observation, fork inheritance and exec replacement. */
static DEFINE_RAW_SPINLOCK(exec_state_ptrace_lock);
#endif

static void __free_task_exec_state(struct rcu_head *rcu)
{
	struct task_exec_state *exec_state = container_of(rcu, struct task_exec_state, rcu);

	put_user_ns(exec_state->user_ns);
	kmem_cache_free(task_exec_state_cachep, exec_state);
}

void put_task_exec_state(struct task_exec_state *exec_state)
{
	if (exec_state && refcount_dec_and_test(&exec_state->count))
		call_rcu(&exec_state->rcu, __free_task_exec_state);
}

struct task_exec_state *alloc_task_exec_state(struct user_namespace *user_ns)
{
	struct task_exec_state *exec_state;

	exec_state = kmem_cache_alloc(task_exec_state_cachep, GFP_KERNEL);
	if (!exec_state)
		return NULL;
	refcount_set(&exec_state->count, 1);
	exec_state->dumpable = TASK_DUMPABLE_OFF;
	exec_state->user_ns = get_user_ns(user_ns);
#ifdef CONFIG_MSEAL_RUNSC_EXCEPTION
	exec_state->verified_runsc = false;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE
	exec_state->ptrace_observed = false;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
	exec_state->external_observed = false;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	exec_state->integrity_enrolled = false;
#endif
	return exec_state;
}

struct task_exec_state *task_exec_state_rcu(const struct task_struct *tsk)
{
	struct task_exec_state *exec_state;

	exec_state = rcu_dereference_check(tsk->exec_state,
					   lockdep_is_held(&tsk->alloc_lock));
	WARN_ON_ONCE(!exec_state);
	return exec_state;
}

struct task_exec_state *task_exec_state_replace(struct task_struct *tsk,
						struct task_exec_state *exec_state)
{
	/*
	 * Updates must hold both locks so callers needing a consistent
	 * snapshot of mm + dumpability are covered.
	 */
	lockdep_assert_held(&tsk->alloc_lock);
	lockdep_assert_held_write(&tsk->signal->exec_update_lock);

#ifdef CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
	exec_state->ptrace_observed = task_exec_state_rcu(tsk)->ptrace_observed;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
	exec_state->external_observed = task_exec_state_rcu(tsk)->external_observed;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	exec_state->integrity_enrolled = task_exec_state_rcu(tsk)->integrity_enrolled;
	if (exec_state->integrity_enrolled)
		mm_flags_set(MMF_IRREVIA_PROCESS_GUARDED, tsk->mm);
#endif
	return rcu_replace_pointer(tsk->exec_state, exec_state, true);
}

#ifdef CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE
void task_exec_state_mark_ptraced(struct task_struct *task)
{
	struct task_exec_state *state;

	lockdep_assert_held_write(&tasklist_lock);
	guard(rcu)();
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
	state = task_exec_state_rcu(task);
	if (state != &init_task_exec_state)
		WRITE_ONCE(state->ptrace_observed, true);
}

void task_exec_state_inherit_ptrace(struct task_struct *child)
{
	struct task_exec_state *parent_state, *child_state;

	lockdep_assert_held_write(&tasklist_lock);
	/* Current cannot exec during clone, and the child is still private. */
	parent_state = rcu_dereference_protected(current->exec_state, true);
	child_state = rcu_dereference_protected(child->exec_state, true);
	if (child_state == parent_state && !IS_ENABLED(CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT))
		return;
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	if (parent_state != &init_task_exec_state && !parent_state->integrity_enrolled &&
	    !same_thread_group(current, child) &&
	    (child_state == parent_state || (child->files && child->files == current->files)))
		WRITE_ONCE(parent_state->external_observed, true);
#endif
	if (child_state == parent_state)
		return;
	child_state->ptrace_observed = parent_state->ptrace_observed;
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
	child_state->external_observed = parent_state->external_observed;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	child_state->integrity_enrolled = parent_state->integrity_enrolled;
	if (child_state->integrity_enrolled && child->mm)
		mm_flags_set(MMF_IRREVIA_PROCESS_GUARDED, child->mm);
#endif
}

int task_exec_state_ptrace_observed(const struct task_struct *task)
{
	guard(rcu)();
	return READ_ONCE(task_exec_state_rcu(task)->ptrace_observed);
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
static void mark_observed_locked(struct task_struct *task)
{
	struct task_exec_state *state = task_exec_state_rcu(task);
	struct task_struct *leader;

	lockdep_assert_held(&exec_state_ptrace_lock);
	if (state != &init_task_exec_state)
		WRITE_ONCE(state->external_observed, true);

	/* Exec can replace the group leader while a thread is being observed. */
	leader = pid_task(task_tgid(task), PIDTYPE_TGID);
	if (leader && leader != task) {
		state = task_exec_state_rcu(leader);
		if (state != &init_task_exec_state)
			WRITE_ONCE(state->external_observed, true);
	}
}

void task_exec_state_mark_observed(struct task_struct *task)
{
	if (same_thread_group(current, task))
		return;
	guard(rcu)();
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
	mark_observed_locked(task);
}

bool task_exec_state_observed(const struct task_struct *task)
{
	const struct task_exec_state *state;

	guard(rcu)();
	state = task_exec_state_rcu(task);
	return READ_ONCE(state->ptrace_observed) || READ_ONCE(state->external_observed);
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
bool task_exec_state_enrolled(const struct task_struct *task)
{
	guard(rcu)();
	return READ_ONCE(task_exec_state_rcu(task)->integrity_enrolled);
}

bool task_exec_state_mm_guarded(struct mm_struct *mm)
{
	return mm && mm != current->mm && mm_flags_test(MMF_IRREVIA_PROCESS_GUARDED, mm);
}

int task_exec_state_enroll(void)
{
	struct task_exec_state *state;
	struct mm_struct *mm = current->mm;

	if (!mm || !current->files)
		return -EINVAL;

	guard(write_lock_irq)(&tasklist_lock);
	guard(rcu)();
	guard(raw_spinlock)(&exec_state_ptrace_lock);
	state = task_exec_state_rcu(current);
	if (state == &init_task_exec_state)
		return -EINVAL;
	if (state->integrity_enrolled)
		return -EALREADY;
	if (current->ptrace || state->ptrace_observed || state->external_observed)
		return -EACCES;
	if (current->signal->irrevia_observers || !thread_group_empty(current) ||
	    !list_empty(&current->children) ||
	    atomic_read(&mm->mm_users) != 1 || atomic_read(&current->files->count) != 1)
		return -EBUSY;
	mm_flags_set(MMF_IRREVIA_PROCESS_GUARDED, mm);
	WRITE_ONCE(state->integrity_enrolled, true);
	return 0;
}

int task_exec_state_admit_observer(struct task_struct *task)
{
	struct task_exec_state *state;

	if (same_thread_group(current, task))
		return 0;
	guard(rcu)();
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
	state = task_exec_state_rcu(task);
	if (state->integrity_enrolled)
		return -EACCES;
	if (state != &init_task_exec_state)
		WRITE_ONCE(state->external_observed, true);
	return 0;
}

/* Keep a one-shot observer accounted for until it can record the outcome. */
int task_exec_state_begin_observation(struct task_struct *task)
{
	if (same_thread_group(current, task))
		return 0;
	guard(rcu)();
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
	if (task_exec_state_rcu(task)->integrity_enrolled)
		return -EACCES;
	/* The count follows the thread group through exec. */
	task->signal->irrevia_observers++;
	return 0;
}

void task_exec_state_end_observation(struct task_struct *task, bool observed)
{
	if (same_thread_group(current, task))
		return;
	guard(rcu)();
	guard(raw_spinlock_irqsave)(&exec_state_ptrace_lock);
	if (observed)
		mark_observed_locked(task);
	task->signal->irrevia_observers--;
}
#endif

/*
 * The non-CLONE_VM clone path: allocate a fresh exec_state and
 * inherit the parent's dumpable mode and user_ns reference.  CLONE_VM
 * siblings refcount-share via copy_exec_state() in fork.c; only this
 * path and execve() ever allocate.
 */
int task_exec_state_copy(struct task_struct *tsk)
{
	struct task_exec_state *src, *dst;

	src = rcu_dereference_protected(current->exec_state, true);
	dst = alloc_task_exec_state(src->user_ns);
	if (!dst)
		return -ENOMEM;
	dst->dumpable = READ_ONCE(src->dumpable);
#ifdef CONFIG_MSEAL_RUNSC_EXCEPTION
	dst->verified_runsc = src->verified_runsc;
#endif
	rcu_assign_pointer(tsk->exec_state, dst);
	return 0;
}

/*
 * Store TASK_DUMPABLE_* on current->exec_state.  All callers
 * (commit_creds, begin_new_exec, prctl(PR_SET_DUMPABLE)) act on the
 * running task, which guarantees ->exec_state is allocated and cannot
 * be replaced under us.
 */
void task_exec_state_set_dumpable(enum task_dumpable value)
{
	struct task_exec_state *exec_state;

	if (WARN_ON_ONCE(value > TASK_DUMPABLE_ROOT))
		value = TASK_DUMPABLE_OFF;

	exec_state = rcu_dereference_protected(current->exec_state, true);
	/* mm-less tasks share init_task's exec_state; never mutate it */
	if (WARN_ON_ONCE(exec_state == &init_task_exec_state))
		return;
	WRITE_ONCE(exec_state->dumpable, value);
}

enum task_dumpable task_exec_state_get_dumpable(struct task_struct *task)
{
	struct task_exec_state *exec_state;

	guard(rcu)();
	exec_state = rcu_dereference(task->exec_state);
	if (task_exec_state_enrolled(task))
		return TASK_DUMPABLE_OFF;
	return READ_ONCE(exec_state->dumpable);
}

void __init exec_state_init(void)
{
	task_exec_state_cachep = kmem_cache_create("task_exec_state",
			sizeof(struct task_exec_state), 0,
			SLAB_HWCACHE_ALIGN | SLAB_PANIC | SLAB_ACCOUNT,
			NULL);
}
