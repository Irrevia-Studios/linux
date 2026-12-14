// SPDX-License-Identifier: GPL-2.0-only

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/spinlock.h>
#include <linux/sysfs.h>
#include <linux/wait.h>

static DEFINE_SPINLOCK(bpf_jit_admission_lock);
static atomic_t bpf_jit_active = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(bpf_jit_drain);
static bool bpf_jit_closed __read_mostly;

bool bpf_jit_is_closed(void)
{
	return READ_ONCE(bpf_jit_closed);
}

bool bpf_jit_begin(void)
{
	bool allowed;

	guard(spinlock_irqsave)(&bpf_jit_admission_lock);
	allowed = !bpf_jit_closed;
	if (allowed)
		atomic_inc(&bpf_jit_active);
	return allowed;
}

void bpf_jit_end(void)
{
	if (atomic_dec_and_test(&bpf_jit_active))
		wake_up_all(&bpf_jit_drain);
}

static ssize_t bpf_jit_cutoff_show(struct kobject *kobj,
				   struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", bpf_jit_is_closed() &&
			  !atomic_read(&bpf_jit_active));
}

static ssize_t bpf_jit_cutoff_store(struct kobject *kobj,
				    struct kobj_attribute *attr,
				    const char *buf, size_t count)
{
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!sysfs_streq(buf, "1"))
		return -EINVAL;

	/* Close admission before waiting for already admitted generators. */
	scoped_guard(spinlock_irqsave, &bpf_jit_admission_lock)
		WRITE_ONCE(bpf_jit_closed, true);
	wait_event(bpf_jit_drain, !atomic_read(&bpf_jit_active));
	return count;
}

static struct kobj_attribute bpf_jit_cutoff_attr = __ATTR_RW(bpf_jit_cutoff);

static int __init bpf_jit_cutoff_init(void)
{
	return sysfs_create_file(kernel_kobj, &bpf_jit_cutoff_attr.attr);
}
late_initcall(bpf_jit_cutoff_init);
