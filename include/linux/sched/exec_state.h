// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Christian Brauner <brauner@kernel.org> */
#ifndef _LINUX_SCHED_EXEC_STATE_H
#define _LINUX_SCHED_EXEC_STATE_H

#include <linux/init.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched/coredump.h>
#include <linux/user_namespace.h>

struct task_exec_state {
	refcount_t		count;
	enum task_dumpable	dumpable;
	struct user_namespace	*user_ns;
#ifdef CONFIG_MSEAL_RUNSC_EXCEPTION
	bool			verified_runsc;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE
	bool			ptrace_observed;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
	bool			external_observed;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	bool			integrity_enrolled;
#endif
	struct rcu_head		rcu;
};

extern struct task_exec_state init_task_exec_state;

struct task_exec_state *alloc_task_exec_state(struct user_namespace *user_ns);
void put_task_exec_state(struct task_exec_state *exec_state);
struct task_exec_state *task_exec_state_rcu(const struct task_struct *tsk);
struct task_exec_state *task_exec_state_replace(struct task_struct *tsk,
						struct task_exec_state *exec_state);
int task_exec_state_copy(struct task_struct *tsk);
void __init exec_state_init(void);

#ifdef CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE
void task_exec_state_mark_ptraced(struct task_struct *task);
void task_exec_state_inherit_ptrace(struct task_struct *child);
int task_exec_state_ptrace_observed(const struct task_struct *task);
#else
static inline void task_exec_state_mark_ptraced(struct task_struct *task) {}
static inline void task_exec_state_inherit_ptrace(struct task_struct *child) {}
static inline int task_exec_state_ptrace_observed(const struct task_struct *task)
{
	return -1;
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
void task_exec_state_mark_observed(struct task_struct *task);
bool task_exec_state_observed(const struct task_struct *task);
#else
static inline void task_exec_state_mark_observed(struct task_struct *task) {}
#endif

struct mm_struct;

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
bool task_exec_state_enrolled(const struct task_struct *task);
int task_exec_state_enroll(void);
int task_exec_state_admit_observer(struct task_struct *task);
int task_exec_state_begin_observation(struct task_struct *task);
void task_exec_state_end_observation(struct task_struct *task, bool observed);
bool task_exec_state_mm_guarded(struct mm_struct *mm);
#else
static inline bool task_exec_state_enrolled(const struct task_struct *task)
{
	return false;
}

static inline int task_exec_state_admit_observer(struct task_struct *task)
{
	return 0;
}

static inline int task_exec_state_begin_observation(struct task_struct *task)
{
	return 0;
}

static inline void task_exec_state_end_observation(struct task_struct *task, bool observed)
{
	if (observed)
		task_exec_state_mark_observed(task);
}

static inline bool task_exec_state_mm_guarded(struct mm_struct *mm)
{
	return false;
}
#endif

DEFINE_FREE(put_task_exec_state, struct task_exec_state *, put_task_exec_state(_T))

#endif /* _LINUX_SCHED_EXEC_STATE_H */
