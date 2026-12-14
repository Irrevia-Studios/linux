// SPDX-License-Identifier: GPL-2.0

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <uapi/linux/irrevia.h>

#include "roles.h"

struct irrevia_broker_session {
	struct pid *pid;
	const struct cred *owner;
	bool ready;
};

static DEFINE_MUTEX(broker_lock);
static struct irrevia_broker_session *broker_session;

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

bool irrevia_broker_ready(void)
{
	guard(mutex)(&broker_lock);
	return broker_session && broker_session->ready && irrevia_broker_is_live(broker_session);
}

static void irrevia_broker_free(struct irrevia_broker_session *session)
{
	put_cred(session->owner);
	put_pid(session->pid);
	kfree(session);
}

static int irrevia_broker_open(struct inode *inode, struct file *file)
{
	struct irrevia_broker_session *session;
	struct pid *pid = task_tgid(current);

	if (!irrevia_broker_cred_matches(current_cred(), pid, NULL))
		return -EACCES;
	session = kzalloc_obj(*session, GFP_KERNEL_ACCOUNT);
	if (!session)
		return -ENOMEM;

	session->pid = get_pid(pid);
	session->owner = get_current_cred();
	scoped_guard(mutex, &broker_lock) {
		if (!broker_session || !irrevia_broker_is_live(broker_session)) {
			broker_session = session;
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
		if (broker_session == session)
			broker_session = NULL;
	}
	irrevia_broker_free(session);
	return 0;
}

static int irrevia_broker_flush(struct file *file, fl_owner_t id)
{
	struct irrevia_broker_session *session = file->private_data;

	if (irrevia_broker_cred_matches(current_cred(), task_tgid(current), session->owner)) {
		guard(mutex)(&broker_lock);
		if (broker_session == session)
			broker_session = NULL;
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
	int len;
	long ret = 0;

	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	task = pidfd_get_task(request.pidfd, &pidfd_flags);
	if (IS_ERR(task))
		return PTR_ERR(task);
	if (READ_ONCE(task->flags) & PF_EXITING) {
		put_task_struct(task);
		return -ESRCH;
	}
	cred = get_task_cred(task);
	pid1 = task_tgid_nr(task) == 1;
	put_task_struct(task);
	len = irrevia_cred_identity(cred, pid1, &identity);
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

static long irrevia_broker_ioctl(struct file *file, unsigned int command,
				 unsigned long argument)
{
	struct irrevia_broker_session *session = file->private_data;

	if (!irrevia_broker_cred_matches(current_cred(), task_tgid(current), session->owner))
		return -EACCES;

	scoped_guard(mutex, &broker_lock) {
		if (broker_session != session)
			return -ESTALE;
		if (command == IRREVIA_BROKER_READY) {
			if (session->ready)
				return -EALREADY;
			session->ready = true;
			return 0;
		}
	}
	if (command == IRREVIA_BROKER_IDENTITY)
		return irrevia_broker_read_identity((void __user *)argument);
	return -ENOTTY;
}

static const struct file_operations irrevia_broker_fops = {
	.open = irrevia_broker_open,
	.flush = irrevia_broker_flush,
	.release = irrevia_broker_release,
	.unlocked_ioctl = irrevia_broker_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static int __init irrevia_broker_init(void)
{
	return PTR_ERR_OR_ZERO(securityfs_create_file("irrevia_permissionsd", 0600, NULL,
						     NULL, &irrevia_broker_fops));
}
late_initcall(irrevia_broker_init);
