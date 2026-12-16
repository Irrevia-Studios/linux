// SPDX-License-Identifier: GPL-2.0

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <uapi/linux/irrevia.h>

#include "permissions_grants.h"
#include "permissions_storage.h"
#include "roles.h"

struct irrevia_broker_session {
	struct rcu_head rcu;
	struct pid *pid;
	const struct cred *owner;
	u64 generation;
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	struct irrevia_storage_queue storage;
#endif
};

static DEFINE_MUTEX(broker_lock);
static struct irrevia_broker_session __rcu *broker_session;
static atomic64_t policy_sequence = ATOMIC64_INIT(0);

static struct irrevia_broker_session *irrevia_broker_locked_session(void)
{
	return rcu_dereference_protected(broker_session, lockdep_is_held(&broker_lock));
}

static bool irrevia_broker_is_live(const struct irrevia_broker_session *session)
{
	struct task_struct *task;
	bool live;

	rcu_read_lock();
	task = pid_task(session->pid, PIDTYPE_TGID);
	live = task && !(READ_ONCE(task->flags) & PF_EXITING) &&
	       irrevia_broker_cred_matches(__task_cred(task), session->pid, session->owner);
	rcu_read_unlock();
	return live;
}

u64 irrevia_broker_generation(void)
{
	const struct irrevia_broker_session *session;
	u64 generation;

	guard(rcu)();
	session = rcu_dereference(broker_session);
	if (!session)
		return 0;
	generation = READ_ONCE(session->generation);
	return generation && irrevia_broker_is_live(session) ? generation : 0;
}

bool irrevia_broker_ready(void)
{
	return irrevia_broker_generation() != 0;
}

static void irrevia_broker_free(struct irrevia_broker_session *session)
{
	put_cred(session->owner);
	put_pid(session->pid);
	kfree(session);
}

#ifndef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
static void irrevia_broker_free_rcu(struct rcu_head *rcu)
{
	irrevia_broker_free(container_of(rcu, struct irrevia_broker_session, rcu));
}
#endif

static int irrevia_broker_open(struct inode *inode, struct file *file)
{
	struct irrevia_broker_session *session, *active;
	struct pid *pid = task_tgid(current);

	if (!irrevia_broker_cred_matches(current_cred(), pid, NULL))
		return -EACCES;
	session = kzalloc_obj(*session, GFP_KERNEL_ACCOUNT);
	if (!session)
		return -ENOMEM;

	session->pid = get_pid(pid);
	session->owner = get_current_cred();
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	spin_lock_init(&session->storage.lock);
	init_waitqueue_head(&session->storage.wait);
#endif
	scoped_guard(mutex, &broker_lock) {
		active = irrevia_broker_locked_session();
		if (!active || !irrevia_broker_is_live(active)) {
			rcu_assign_pointer(broker_session, session);
			file->private_data = session;
			return 0;
		}
	}

	irrevia_broker_free(session);
	return -EBUSY;
}

static int irrevia_broker_release(struct inode *inode, struct file *file)
{
	struct irrevia_broker_session *session = file->private_data;

	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() == session)
			RCU_INIT_POINTER(broker_session, NULL);
	}
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	synchronize_rcu();
	irrevia_storage_queue_clear(&session->storage);
	irrevia_broker_free(session);
#else
	call_rcu(&session->rcu, irrevia_broker_free_rcu);
#endif
	return 0;
}

static int irrevia_broker_flush(struct file *file, fl_owner_t id)
{
	struct irrevia_broker_session *session = file->private_data;

	if (irrevia_broker_cred_matches(current_cred(), task_tgid(current), session->owner)) {
		guard(mutex)(&broker_lock);
		if (irrevia_broker_locked_session() == session) {
			RCU_INIT_POINTER(broker_session, NULL);
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
			wake_up_interruptible_poll(&session->storage.wait, EPOLLHUP);
#endif
		}
	}
	return 0;
}

static long irrevia_broker_read_identity(void __user *argument)
{
	struct irrevia_broker_identity request;
	struct task_struct *task;
	const struct cred *cred;
	unsigned int pidfd_flags;
	bool pid1;
	char *identity;
	int len, ptrace_observed;
	long ret = 0;

	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	task = pidfd_get_task(request.pidfd, &pidfd_flags);
	if (IS_ERR(task))
		return PTR_ERR(task);
	if (IS_ENABLED(CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE)) {
		ret = down_read_killable(&task->signal->exec_update_lock);
		if (ret) {
			put_task_struct(task);
			return ret;
		}
	}
	if (READ_ONCE(task->flags) & PF_EXITING) {
		if (IS_ENABLED(CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE))
			up_read(&task->signal->exec_update_lock);
		put_task_struct(task);
		return -ESRCH;
	}
	cred = get_task_cred(task);
	pid1 = task_tgid_nr(task) == 1;
	ptrace_observed = task_exec_state_ptrace_observed(task);
	if (IS_ENABLED(CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE))
		up_read(&task->signal->exec_update_lock);
	put_task_struct(task);
	len = irrevia_cred_identity(cred, pid1, ptrace_observed, &identity);
	put_cred(cred);
	if (len < 0)
		return len;

	if (request.size < len)
		ret = -ERANGE;
	else if (copy_to_user(u64_to_user_ptr(request.buffer), identity, len))
		ret = -EFAULT;
	kfree(identity);
	request.size = len;
	if (copy_to_user(argument, &request, sizeof(request)))
		return -EFAULT;
	return ret;
}

#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
static long irrevia_broker_set_grant(struct irrevia_broker_session *session,
				     void __user *argument)
{
	struct irrevia_broker_grant request;
	struct task_struct *task;
	const struct cred *cred;
	unsigned int pidfd_flags;
	int ret;

	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	task = pidfd_get_task(request.pidfd, &pidfd_flags);
	if (IS_ERR(task))
		return PTR_ERR(task);
	cred = get_task_cred(task);
	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() != session ||
		    !irrevia_broker_is_live(session) ||
		    !session->generation || session->generation != request.policy_generation)
			ret = -ESTALE;
		else if (READ_ONCE(task->flags) & PF_EXITING)
			ret = -ESRCH;
		else
			ret = irrevia_grants_update(irrevia_cred_grants(cred),
						    &request, task, cred);
	}
	put_cred(cred);
	put_task_struct(task);
	return ret;
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
void irrevia_storage_report(const struct path *path,
			     const struct irrevia_broker_file_event *data)
{
	struct irrevia_broker_session *session;
	struct irrevia_storage_queue *queue;
	struct irrevia_storage_event *event;
	unsigned int slot;

	guard(rcu)();
	session = rcu_dereference(broker_session);
	if (!session || READ_ONCE(session->generation) != data->policy_generation)
		return;
	queue = &session->storage;
	scoped_guard(spinlock, &queue->lock) {
		if (queue->count == IRREVIA_STORAGE_EVENT_LIMIT)
			return;
		slot = (queue->head + queue->count++) % IRREVIA_STORAGE_EVENT_LIMIT;
		event = &queue->events[slot];
		event->data = *data;
		event->path = *path;
		path_get(&event->path);
		event->pid = get_task_pid(current, PIDTYPE_PID);
	}
	wake_up_interruptible_poll(&queue->wait, EPOLLIN | EPOLLRDNORM);
}

static __poll_t irrevia_broker_poll(struct file *file, poll_table *wait)
{
	struct irrevia_broker_session *session = file->private_data;

	if (!irrevia_broker_cred_matches(current_cred(), task_tgid(current), session->owner))
		return EPOLLERR;
	poll_wait(file, &session->storage.wait, wait);
	guard(rcu)();
	if (rcu_dereference(broker_session) != session)
		return EPOLLHUP;
	return READ_ONCE(session->storage.count) ? EPOLLIN | EPOLLRDNORM : 0;
}

static long irrevia_broker_manage_storage(struct irrevia_broker_session *session,
					  void __user *argument)
{
	struct irrevia_broker_storage request;
	int ret;

	if (copy_from_user(&request, argument, sizeof(request))) {
		ret = -EFAULT;
		goto erase_key;
	}
	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() != session)
			ret = -ESTALE;
		else
			ret = irrevia_storage_manage(&request);
	}
erase_key:
	memzero_explicit(request.owner_key, sizeof(request.owner_key));
	return ret;
}

static long irrevia_broker_set_file_grant(struct irrevia_broker_session *session,
					  void __user *argument)
{
	struct irrevia_broker_file_grant request;
	struct task_struct *task;
	const struct cred *cred;
	unsigned int pidfd_flags;
	int ret;

	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	CLASS(fd_raw, target)(request.targetfd);
	if (fd_empty(target))
		return -EBADF;
	task = pidfd_get_task(request.pidfd, &pidfd_flags);
	if (IS_ERR(task))
		return PTR_ERR(task);
	cred = get_task_cred(task);
	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() != session || !session->generation ||
		    session->generation != request.policy_generation ||
		    !irrevia_broker_is_live(session))
			ret = -ESTALE;
		else if (READ_ONCE(task->flags) & PF_EXITING)
			ret = -ESRCH;
		else
			ret = irrevia_storage_set_rule(irrevia_cred_grants(cred), &request,
						      &fd_file(target)->f_path);
	}
	put_cred(cred);
	put_task_struct(task);
	return ret;
}

static long irrevia_broker_bind_file_owner(struct irrevia_broker_session *session,
					   void __user *argument)
{
	struct irrevia_broker_file_owner request;
	struct task_struct *task;
	const struct cred *cred;
	unsigned int flags;
	int ret;

	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	task = pidfd_get_task(request.pidfd, &flags);
	if (IS_ERR(task))
		return PTR_ERR(task);
	cred = get_task_cred(task);
	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() != session || !session->generation ||
		    session->generation != request.policy_generation ||
		    !irrevia_broker_is_live(session))
			ret = -ESTALE;
		else if (READ_ONCE(task->flags) & PF_EXITING)
			ret = -ESRCH;
		else
			ret = irrevia_storage_bind_owner(irrevia_cred_grants(cred), &request);
	}
	put_cred(cred);
	put_task_struct(task);
	return ret;
}
#endif

static long irrevia_broker_ioctl(struct file *file, unsigned int command,
				 unsigned long argument)
{
	struct irrevia_broker_session *session = file->private_data;

	if (!irrevia_broker_cred_matches(current_cred(), task_tgid(current), session->owner))
		return -EACCES;

	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() != session)
			return -ESTALE;
		if (command == IRREVIA_BROKER_READY) {
			if (session->generation)
				return -EALREADY;
			WRITE_ONCE(session->generation, atomic64_inc_return(&policy_sequence));
			return 0;
		}
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
		if (command == IRREVIA_BROKER_RESET_GRANTS) {
			if (!session->generation)
				return -EAGAIN;
			WRITE_ONCE(session->generation, atomic64_inc_return(&policy_sequence));
			return 0;
		}
#endif
	}
	if (command == IRREVIA_BROKER_IDENTITY)
		return irrevia_broker_read_identity((void __user *)argument);
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	if (command == IRREVIA_BROKER_SET_GRANT)
		return irrevia_broker_set_grant(session, (void __user *)argument);
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	if (command == IRREVIA_BROKER_MANAGE_STORAGE)
		return irrevia_broker_manage_storage(session, (void __user *)argument);
	if (command == IRREVIA_BROKER_SET_FILE_GRANT)
		return irrevia_broker_set_file_grant(session, (void __user *)argument);
	if (command == IRREVIA_BROKER_BIND_FILE_OWNER)
		return irrevia_broker_bind_file_owner(session, (void __user *)argument);
	if (command == IRREVIA_BROKER_NEXT_FILE_EVENT)
		return irrevia_storage_next_event(&session->storage, READ_ONCE(session->generation),
						   (void __user *)argument);
#endif
	return -ENOTTY;
}

static const struct file_operations irrevia_broker_fops = {
	.open = irrevia_broker_open,
	.flush = irrevia_broker_flush,
	.release = irrevia_broker_release,
	.unlocked_ioctl = irrevia_broker_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	.poll = irrevia_broker_poll,
#endif
};

static int __init irrevia_broker_init(void)
{
	return PTR_ERR_OR_ZERO(securityfs_create_file("irrevia_permissionsd", 0600, NULL,
						     NULL, &irrevia_broker_fops));
}
late_initcall(irrevia_broker_init);
