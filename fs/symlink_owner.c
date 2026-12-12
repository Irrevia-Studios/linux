// SPDX-License-Identifier: GPL-2.0-only

#include <linux/cache.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/kstrtox.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/set_memory.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/user_namespace.h>
#include <linux/vmalloc.h>

#include "internal.h"

static struct page *symlink_owner_gid_page __ro_after_init;
static DEFINE_MUTEX(symlink_owner_gid_lock);

static struct page *symlink_owner_page(void)
{
	/* Pair with publication of the initialized, protected page. */
	return smp_load_acquire(&symlink_owner_gid_page);
}

static kgid_t symlink_owner_group(void)
{
	struct page *page = symlink_owner_page();
	const kgid_t *gid;

	if (!page)
		return INVALID_GID;
	gid = page_address(page);
	return READ_ONCE(*gid);
}

bool vfs_symlink_owner_required(void)
{
	kgid_t gid = symlink_owner_group();

	return gid_valid(gid) && in_group_p(gid);
}

static ssize_t symlink_owner_gid_show(struct kobject *kobj,
				      struct kobj_attribute *attr, char *buf)
{
	kgid_t gid = symlink_owner_group();

	if (!gid_valid(gid))
		return sysfs_emit(buf, "-1\n");
	return sysfs_emit(buf, "%u\n", __kgid_val(gid));
}

static ssize_t symlink_owner_gid_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	struct page *page = symlink_owner_page();
	kgid_t gid = INVALID_GID;
	kgid_t *writable;
	ssize_t ret;
	u32 value;

	if (!ns_capable(&init_user_ns, CAP_SYS_ADMIN))
		return -EPERM;
	if (!page)
		return -ENODEV;

	if (!sysfs_streq(buf, "-1")) {
		ret = kstrtou32(buf, 10, &value);
		if (ret)
			return ret;
		gid = make_kgid(&init_user_ns, value);
		if (!gid_valid(gid))
			return -EINVAL;
	}

	mutex_lock(&symlink_owner_gid_lock);
	writable = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (writable) {
		WRITE_ONCE(*writable, gid);
		vunmap(writable);
		vm_unmap_aliases();
		ret = count;
	} else {
		ret = -ENOMEM;
	}
	mutex_unlock(&symlink_owner_gid_lock);
	return ret;
}

static const struct kobj_attribute symlink_owner_gid_attr =
	__ATTR_RW(symlink_owner_gid);

static int __init symlink_owner_gid_init(void)
{
	struct page *page;
	kgid_t *gid;
	int err;

	if (!kernel_kobj)
		return -ENODEV;
	page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!page)
		return -ENOMEM;

	gid = page_address(page);
	*gid = INVALID_GID;
	err = set_memory_ro((unsigned long)gid, 1);
	if (!err)
		err = sysfs_create_file(kernel_kobj, &symlink_owner_gid_attr.attr);
	if (err) {
		if (set_memory_rw((unsigned long)gid, 1))
			pr_err("Failed to restore writability of the symlink owner GID page\n");
		else
			__free_page(page);
		return err;
	}

	/* Readers can use the direct mapping as soon as the page is published. */
	smp_store_release(&symlink_owner_gid_page, page);
	return 0;
}
late_initcall(symlink_owner_gid_init);
