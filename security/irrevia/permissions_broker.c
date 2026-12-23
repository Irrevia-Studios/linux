// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/pid.h>
#include <linux/pidfd.h>
#include <linux/pid_namespace.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/sched/user.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <uapi/linux/irrevia.h>

#include "permissions_grants.h"
#include "permissions_storage.h"
#include "roles.h"

#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
#define IRREVIA_NATIVE_EVENT_LIMIT 64
#define IRREVIA_WX_IMAGE_LIMIT 32
#define IRREVIA_NATIVE_TIMEOUT (30 * HZ)

struct irrevia_native_event {
	struct irrevia_broker_native_event data;
	struct pid *pid;
};

struct irrevia_native_queue {
	spinlock_t lock;
	wait_queue_head_t wait;
	unsigned int head;
	unsigned int count;
	struct irrevia_native_event events[IRREVIA_NATIVE_EVENT_LIMIT];
};

static bool server_profile;
static DECLARE_WAIT_QUEUE_HEAD(native_decisions);
#endif

struct irrevia_broker_session {
	struct rcu_head rcu;
	struct pid *pid;
	const struct cred *owner;
	u64 generation;
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	u32 profile;
	struct irrevia_native_queue native;
	unsigned int wx_count;
	struct irrevia_broker_wx wx_images[IRREVIA_WX_IMAGE_LIMIT];
#endif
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

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
#define IRREVIA_ENROLLMENT_LIMIT 32
#define IRREVIA_ENROLLMENT_TIMEOUT (5 * HZ)

struct pending_enrollment {
	struct list_head link;
	struct completion reply;
	struct irrevia_broker_enrollment data;
	struct pid *pid;
	int result;
	bool delivered;
	bool resolved;
};

static LIST_HEAD(enrollments);
static DECLARE_WAIT_QUEUE_HEAD(enrollment_wait);
static unsigned int enrollment_count;
static u64 enrollment_sequence;

static bool enrollment_session_matches(const struct irrevia_broker_session *session,
				       u64 generation)
{
	lockdep_assert_held(&broker_lock);
	return session && generation && session->generation == generation &&
	       irrevia_broker_is_live(session);
}

static void enrollment_cancel_locked(u64 generation)
{
	struct pending_enrollment *pending;

	lockdep_assert_held(&broker_lock);
	list_for_each_entry(pending, &enrollments, link) {
		if (pending->data.policy_generation == generation) {
			pending->result = -ESTALE;
			if (!pending->resolved) {
				pending->resolved = true;
				complete(&pending->reply);
			}
		}
	}
	wake_up_interruptible_poll(&enrollment_wait, EPOLLHUP);
}

int irrevia_broker_enroll(void)
{
	const struct cred *cred = current_cred();
	struct irrevia_grants *grants = irrevia_cred_grants(cred);
	struct pending_enrollment pending = { .result = -EACCES };
	struct irrevia_broker_session *session;
	struct file *image, *final_image;
	u64 grant_generation, final_instance, final_generation, deadline;
	int ret;

	if (!grants || !irrevia_broker_generation())
		return -EACCES;
	ret = irrevia_report_current_image(cred, pending.data.image_sha384);
	if (ret)
		return ret;
	if (atomic_cmpxchg(&cred->user->irrevia_integrity_enrollment, 0, 1))
		return -EAGAIN;
	image = get_task_exe_file(current);
	if (!image) {
		ret = -ENODATA;
		goto out_account;
	}
	pending.pid = get_pid(task_tgid(current));
	pending.data.uid = __kuid_val(irrevia_grants_account_uid(grants));
	deadline = ktime_get_boottime_ns() + 5 * NSEC_PER_SEC;
	init_completion(&pending.reply);
	irrevia_grants_identity(grants, &pending.data.instance, &grant_generation);

	scoped_guard(mutex, &broker_lock) {
		session = irrevia_broker_locked_session();
		if (!session || !enrollment_session_matches(session, session->generation)) {
			ret = -EACCES;
			goto out_image;
		}
		if (enrollment_count >= IRREVIA_ENROLLMENT_LIMIT) {
			ret = -EAGAIN;
			goto out_image;
		}
		pending.data.id = ++enrollment_sequence;
		pending.data.policy_generation = session->generation;
		list_add_tail(&pending.link, &enrollments);
		enrollment_count++;
	}
	wake_up_interruptible_poll(&enrollment_wait, EPOLLIN | EPOLLRDNORM);

	ret = wait_for_completion_killable_timeout(&pending.reply, IRREVIA_ENROLLMENT_TIMEOUT);
	final_image = get_task_exe_file(current);
	scoped_guard(mutex, &broker_lock) {
		list_del(&pending.link);
		enrollment_count--;
		if (!ret || (ret > 0 && ktime_get_boottime_ns() >= deadline)) {
			ret = -ETIMEDOUT;
		} else if (ret > 0) {
			irrevia_grants_identity(grants, &final_instance, &final_generation);
			session = irrevia_broker_locked_session();
			if (!enrollment_session_matches(session, pending.data.policy_generation) ||
			    current_cred() != cred || final_image != image ||
			    final_instance != pending.data.instance ||
			    final_generation != grant_generation)
				ret = -ESTALE;
			else if (pending.result)
				ret = pending.result;
			else
				ret = task_exec_state_enroll();
		}
	}
	if (final_image)
		fput(final_image);
out_image:
	put_pid(pending.pid);
	fput(image);
out_account:
	atomic_set_release(&cred->user->irrevia_integrity_enrollment, 0);
	return ret;
}

static int enrollment_next(struct irrevia_broker_session *session, void __user *arg)
{
	struct pending_enrollment *pending;

	if (fault_in_safe_writeable(arg, sizeof(pending->data)))
		return -EFAULT;
	guard(mutex)(&broker_lock);
	if (irrevia_broker_locked_session() != session ||
	    !enrollment_session_matches(session, session->generation))
		return -ESTALE;
	list_for_each_entry(pending, &enrollments, link) {
		if (pending->delivered || pending->resolved ||
		    pending->data.policy_generation != session->generation)
			continue;
		pending->data.pid = pid_nr_ns(pending->pid, task_active_pid_ns(current));
		if (!pending->data.pid)
			continue;
		if (copy_to_user_nofault(arg, &pending->data, sizeof(pending->data)))
			return -EFAULT;
		pending->delivered = true;
		return 0;
	}
	return -EAGAIN;
}

static int enrollment_verdict(struct irrevia_broker_session *session, void __user *arg)
{
	struct irrevia_broker_enrollment_verdict verdict;
	struct pending_enrollment *pending;

	if (copy_from_user(&verdict, arg, sizeof(verdict)))
		return -EFAULT;
	if (!verdict.id || verdict.allow > 1 || verdict.reserved)
		return -EINVAL;
	guard(mutex)(&broker_lock);
	if (irrevia_broker_locked_session() != session ||
	    !enrollment_session_matches(session, verdict.policy_generation))
		return -ESTALE;
	list_for_each_entry(pending, &enrollments, link) {
		if (pending->data.id != verdict.id || !pending->delivered ||
		    pending->data.policy_generation != verdict.policy_generation)
			continue;
		if (pending->resolved)
			return -EALREADY;
		pending->resolved = true;
		pending->result = verdict.allow ? 0 : -EACCES;
		complete(&pending->reply);
		return 0;
	}
	return -ESTALE;
}
#else
static inline void enrollment_cancel_locked(u64 generation) {}
#endif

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

#if !defined(CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE) && !defined(CONFIG_SECURITY_IRREVIA_APP_GRANTS)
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
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	spin_lock_init(&session->native.lock);
	init_waitqueue_head(&session->native.wait);
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	spin_lock_init(&session->storage.lock);
	init_waitqueue_head(&session->storage.wait);
#endif
	scoped_guard(mutex, &broker_lock) {
		active = irrevia_broker_locked_session();
		if (!active || !irrevia_broker_is_live(active)) {
			if (active)
				enrollment_cancel_locked(active->generation);
			rcu_assign_pointer(broker_session, session);
			file->private_data = session;
			return 0;
		}
	}

	irrevia_broker_free(session);
	return -EBUSY;
}

#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
bool irrevia_broker_server_profile(void)
{
	return READ_ONCE(server_profile);
}

bool irrevia_broker_system_wx_allowed(const u8 *image)
{
	struct irrevia_broker_session *session;
	unsigned int i;

	guard(rcu)();
	session = rcu_dereference(broker_session);
	if (!session || !smp_load_acquire(&session->generation) || !irrevia_broker_is_live(session))
		return false;
	for (i = 0; i < session->wx_count; i++)
		if (!memcmp(image, session->wx_images[i].image_sha384,
			    sizeof(session->wx_images[i].image_sha384)))
			return true;
	return false;
}

void irrevia_broker_report_native(struct irrevia_grants *grants, unsigned int permission)
{
	struct irrevia_broker_native_event data = { .permission = permission };
	struct irrevia_broker_session *session;
	struct irrevia_native_queue *queue;
	unsigned int slot;

	guard(rcu)();
	session = rcu_dereference(broker_session);
	if (!session)
		return;
	data.policy_generation = READ_ONCE(session->generation);
	if (!data.policy_generation ||
	    irrevia_grants_native_denied(grants, permission, data.policy_generation) ||
	    !irrevia_grants_native_event(grants, &data))
		return;
	queue = &session->native;
	scoped_guard(spinlock, &queue->lock) {
		if (queue->count == IRREVIA_NATIVE_EVENT_LIMIT)
			return;
		slot = (queue->head + queue->count++) % IRREVIA_NATIVE_EVENT_LIMIT;
		queue->events[slot].data = data;
		queue->events[slot].pid = get_task_pid(current, PIDTYPE_PID);
	}
	wake_up_interruptible_poll(&queue->wait, EPOLLIN | EPOLLRDNORM);
}

int irrevia_broker_wait_native(struct irrevia_grants *grants, unsigned int permission)
{
	u64 policy = irrevia_broker_generation();
	u64 account, revision;
	long ret;

	if (!grants || !policy)
		return -EACCES;
	account = irrevia_grants_account_generation(grants);
	revision = irrevia_grants_native_revision(grants, permission);
	if (!irrevia_grants_check(grants, permission))
		return 0;
	if (irrevia_grants_native_denied(grants, permission, policy))
		return -EACCES;
	irrevia_broker_report_native(grants, permission);
	ret = wait_event_interruptible_timeout(native_decisions,
		irrevia_broker_generation() != policy ||
		irrevia_grants_account_generation(grants) != account ||
		irrevia_grants_native_revision(grants, permission) != revision,
		IRREVIA_NATIVE_TIMEOUT);
	if (ret < 0)
		return ret;
	if (irrevia_broker_generation() != policy || irrevia_grants_account_generation(grants) != account)
		return -EACCES;
	return irrevia_grants_check(grants, permission);
}

static bool irrevia_native_pop(struct irrevia_native_queue *queue, struct irrevia_native_event *event)
{
	guard(spinlock)(&queue->lock);
	if (!queue->count)
		return false;
	*event = queue->events[queue->head];
	queue->head = (queue->head + 1) % IRREVIA_NATIVE_EVENT_LIMIT;
	queue->count--;
	return true;
}

static long irrevia_broker_next_native(struct irrevia_broker_session *session, void __user *arg)
{
	struct irrevia_native_event event;
	struct file *pid_file;
	int pidfd;

	while (irrevia_native_pop(&session->native, &event)) {
		if (event.data.policy_generation != READ_ONCE(session->generation)) {
			put_pid(event.pid);
			continue;
		}
		pidfd = pidfd_prepare(event.pid, PIDFD_THREAD, &pid_file);
		put_pid(event.pid);
		if (pidfd == -ESRCH)
			continue;
		if (pidfd < 0)
			return pidfd;
		event.data.pidfd = pidfd;
		if (copy_to_user(arg, &event.data, sizeof(event.data))) {
			fput(pid_file);
			put_unused_fd(pidfd);
			return -EFAULT;
		}
		fd_install(pidfd, pid_file);
		return 0;
	}
	return -EAGAIN;
}
#endif

static int irrevia_broker_release(struct inode *inode, struct file *file)
{
	struct irrevia_broker_session *session = file->private_data;

	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() == session) {
			enrollment_cancel_locked(session->generation);
			RCU_INIT_POINTER(broker_session, NULL);
		}
	}
#if defined(CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE) || defined(CONFIG_SECURITY_IRREVIA_APP_GRANTS)
	synchronize_rcu();
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	irrevia_storage_queue_clear(&session->storage);
#endif
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	{
		struct irrevia_native_event event;

		wake_up_all(&native_decisions);
		while (irrevia_native_pop(&session->native, &event))
			put_pid(event.pid);
	}
#endif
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
			enrollment_cancel_locked(session->generation);
			RCU_INIT_POINTER(broker_session, NULL);
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
			wake_up_interruptible_poll(&session->native.wait, EPOLLHUP);
			wake_up_all(&native_decisions);
#endif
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
				     void __user *argument, bool deny)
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
						    &request, task, cred, deny);
	}
	put_cred(cred);
	put_task_struct(task);
	if (!ret)
		wake_up_all(&native_decisions);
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

static long irrevia_broker_manage_home(struct irrevia_broker_session *session, void __user *arg)
{
	struct irrevia_broker_home request;
	int ret;

	if (copy_from_user(&request, arg, sizeof(request))) {
		ret = -EFAULT;
		goto erase_key;
	}
	scoped_guard(mutex, &broker_lock) {
		if (irrevia_broker_locked_session() != session || !irrevia_broker_is_live(session))
			ret = -ESTALE;
		else
			ret = irrevia_storage_manage_home(&request);
	}
erase_key:
	memzero_explicit(request.owner_key, sizeof(request.owner_key));
	return ret;
}

static long irrevia_broker_file_key(void __user *arg)
{
	struct irrevia_broker_file_key request;
	int ret;

	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	ret = irrevia_storage_file_key(&request);
	if (ret)
		return ret;
	return copy_to_user(arg, &request, sizeof(request)) ? -EFAULT : 0;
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

#if defined(CONFIG_SECURITY_IRREVIA_APP_GRANTS) || \
	defined(CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT)
static __poll_t irrevia_broker_poll(struct file *file, poll_table *wait)
{
	struct irrevia_broker_session *session = file->private_data;
	__poll_t events = 0;

	if (!irrevia_broker_cred_matches(current_cred(), task_tgid(current), session->owner))
		return EPOLLERR;
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	poll_wait(file, &session->native.wait, wait);
	if (READ_ONCE(session->native.count))
		events |= EPOLLIN | EPOLLRDNORM;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	poll_wait(file, &session->storage.wait, wait);
	if (READ_ONCE(session->storage.count))
		events |= EPOLLIN | EPOLLRDNORM;
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	poll_wait(file, &enrollment_wait, wait);
	scoped_guard(mutex, &broker_lock) {
		struct pending_enrollment *pending;

		list_for_each_entry(pending, &enrollments, link) {
			if (!pending->delivered && !pending->resolved &&
			    pending->data.policy_generation == session->generation) {
				events |= EPOLLIN | EPOLLRDNORM;
				break;
			}
		}
	}
#endif
	guard(rcu)();
	return rcu_dereference(broker_session) == session ? events : EPOLLHUP;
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
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
			WRITE_ONCE(server_profile, !!(session->profile & IRREVIA_BROKER_PROFILE_SERVER));
#endif
			smp_store_release(&session->generation, atomic64_inc_return(&policy_sequence));
			return 0;
		}
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
		if (command == IRREVIA_BROKER_ADD_WX) {
			struct irrevia_broker_wx image;

			if (session->generation)
				return -EALREADY;
			if (session->wx_count >= IRREVIA_WX_IMAGE_LIMIT)
				return -ENOSPC;
			if (copy_from_user(&image, (void __user *)argument, sizeof(image)))
				return -EFAULT;
			if (!memchr_inv(image.image_sha384, 0, sizeof(image.image_sha384)))
				return -EINVAL;
			session->wx_images[session->wx_count++] = image;
			return 0;
		}
		if (command == IRREVIA_BROKER_SET_PROFILE) {
			u32 profile;

			if (session->generation)
				return -EALREADY;
			if (copy_from_user(&profile, (void __user *)argument, sizeof(profile)))
				return -EFAULT;
			if (profile & ~IRREVIA_BROKER_PROFILE_SERVER)
				return -EINVAL;
			session->profile = profile;
			return 0;
		}
		if (command == IRREVIA_BROKER_CLEAR_ACCOUNT) {
			u32 uid;
			int ret;

			if (!session->generation)
				return -EAGAIN;
			if (copy_from_user(&uid, (void __user *)argument, sizeof(uid)))
				return -EFAULT;
			ret = irrevia_grants_clear_account(uid);
			wake_up_all(&native_decisions);
			return ret;
		}
		if (command == IRREVIA_BROKER_RESET_GRANTS) {
			if (!session->generation)
				return -EAGAIN;
			enrollment_cancel_locked(session->generation);
			smp_store_release(&session->generation, atomic64_inc_return(&policy_sequence));
			wake_up_all(&native_decisions);
			return 0;
		}
#endif
	}
	if (command == IRREVIA_BROKER_IDENTITY)
		return irrevia_broker_read_identity((void __user *)argument);
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
	if (command == IRREVIA_BROKER_NEXT_ENROLLMENT)
		return enrollment_next(session, (void __user *)argument);
	if (command == IRREVIA_BROKER_ENROLLMENT_VERDICT)
		return enrollment_verdict(session, (void __user *)argument);
#endif
#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
	if (command == IRREVIA_BROKER_SET_GRANT || command == IRREVIA_BROKER_DENY_NATIVE)
		return irrevia_broker_set_grant(session, (void __user *)argument,
						command == IRREVIA_BROKER_DENY_NATIVE);
	if (command == IRREVIA_BROKER_NEXT_NATIVE)
		return irrevia_broker_next_native(session, (void __user *)argument);
#endif
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	if (command == IRREVIA_BROKER_MANAGE_STORAGE)
		return irrevia_broker_manage_storage(session, (void __user *)argument);
	if (command == IRREVIA_BROKER_MANAGE_HOME)
		return irrevia_broker_manage_home(session, (void __user *)argument);
	if (command == IRREVIA_BROKER_FILE_KEY)
		return irrevia_broker_file_key((void __user *)argument);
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
#if defined(CONFIG_SECURITY_IRREVIA_APP_GRANTS) || \
	defined(CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT)
	.poll = irrevia_broker_poll,
#endif
};

static int __init irrevia_broker_init(void)
{
	return PTR_ERR_OR_ZERO(securityfs_create_file("irrevia_permissionsd", 0600, NULL,
						     NULL, &irrevia_broker_fops));
}
late_initcall(irrevia_broker_init);
