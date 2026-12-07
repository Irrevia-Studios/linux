// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2020-2024 Microsoft Corporation. All rights reserved.
 */

#include <linux/dcache.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/security.h>
#include <linux/uaccess.h>

#include "ipe.h"
#include "fs.h"
#include "eval.h"
#include "policy.h"
#include "audit.h"

static struct dentry *root __ro_after_init;
struct dentry *policy_root __ro_after_init;

/**
 * setaudit() - Write handler for the securityfs node, "ipe/success_audit"
 * @f: Supplies a file structure representing the securityfs node.
 * @data: Supplies a buffer passed to the write syscall.
 * @len: Supplies the length of @data.
 * @offset: unused.
 *
 * Return:
 * * Length of buffer written	- Success
 * * %-EPERM			- Insufficient permission
 */
static ssize_t setaudit(struct file *f, const char __user *data,
			size_t len, loff_t *offset)
{
	int rc = 0;
	bool value;

	if (!file_ns_capable(f, &init_user_ns, CAP_MAC_ADMIN))
		return -EPERM;

	rc = kstrtobool_from_user(data, len, &value);
	if (rc)
		return rc;

	WRITE_ONCE(success_audit, value);

	return len;
}

/**
 * getaudit() - Read handler for the securityfs node, "ipe/success_audit"
 * @f: Supplies a file structure representing the securityfs node.
 * @data: Supplies a buffer passed to the read syscall.
 * @len: Supplies the length of @data.
 * @offset: unused.
 *
 * Return: Length of buffer written
 */
static ssize_t getaudit(struct file *f, char __user *data,
			size_t len, loff_t *offset)
{
	const char *result;

	result = ((READ_ONCE(success_audit)) ? "1" : "0");

	return simple_read_from_buffer(data, len, offset, result, 1);
}

#ifndef CONFIG_IPE_ENFORCING_ONLY
/**
 * setenforce() - Write handler for the securityfs node, "ipe/enforce"
 * @f: Supplies a file structure representing the securityfs node.
 * @data: Supplies a buffer passed to the write syscall.
 * @len: Supplies the length of @data.
 * @offset: unused.
 *
 * Return:
 * * Length of buffer written	- Success
 * * %-EPERM			- Insufficient permission
 */
static ssize_t setenforce(struct file *f, const char __user *data,
			  size_t len, loff_t *offset)
{
	int rc = 0;
	bool new_value, old_value;

	if (!file_ns_capable(f, &init_user_ns, CAP_MAC_ADMIN))
		return -EPERM;

	old_value = READ_ONCE(enforce);
	rc = kstrtobool_from_user(data, len, &new_value);
	if (rc)
		return rc;

	if (new_value != old_value) {
		ipe_audit_enforce(new_value, old_value);
		WRITE_ONCE(enforce, new_value);
	}

	return len;
}
#endif

/**
 * getenforce() - Read handler for the securityfs node, "ipe/enforce"
 * @f: Supplies a file structure representing the securityfs node.
 * @data: Supplies a buffer passed to the read syscall.
 * @len: Supplies the length of @data.
 * @offset: unused.
 *
 * Return: Length of buffer written
 */
static ssize_t getenforce(struct file *f, char __user *data,
			  size_t len, loff_t *offset)
{
	const char *result;

	result = ((READ_ONCE(enforce)) ? "1" : "0");

	return simple_read_from_buffer(data, len, offset, result, 1);
}

static ssize_t read_one_way_control(struct file *f, char __user *data,
				    size_t len, loff_t *offset)
{
	const bool *state = file_inode(f)->i_private;
	const char *value = READ_ONCE(*state) ? "1" : "0";

	return simple_read_from_buffer(data, len, offset, value, 1);
}

static ssize_t write_one_way_control(struct file *f, const char __user *data,
				     size_t len, loff_t *offset)
{
	bool *state = file_inode(f)->i_private;
	char value[2];

	if (!file_ns_capable(f, &init_user_ns, CAP_MAC_ADMIN))
		return -EPERM;
	if (*offset || (len != 1 && len != 2))
		return -EINVAL;
	if (copy_from_user(value, data, len))
		return -EFAULT;
	if (value[0] != '1' || (len == 2 && value[1] != '\n'))
		return -EINVAL;

	scoped_guard(mutex, &ipe_policy_lock) {
		if (*state)
			return -EALREADY;
		WRITE_ONCE(*state, true);
	}

	/* Drain evaluations that may have observed the previous trust state. */
	if (state == &ipe_boot_verified_disabled)
		synchronize_rcu();

	return len;
}

/**
 * new_policy() - Write handler for the securityfs node, "ipe/new_policy".
 * @f: Supplies a file structure representing the securityfs node.
 * @data: Supplies a buffer passed to the write syscall.
 * @len: Supplies the length of @data.
 * @offset: unused.
 *
 * Return:
 * * Length of buffer written	- Success
 * * %-EPERM			- Insufficient permission or policy locked
 * * %-ENOMEM			- Out of memory (OOM)
 * * %-EBADMSG			- Policy is invalid
 * * %-ERANGE			- Policy version number overflow
 * * %-EINVAL			- Policy version parsing error
 * * %-EEXIST			- Same name policy already deployed
 * * %-ENOKEY			- Policy signing key not found
 * * %-EKEYREJECTED		- Policy signature verification failed
 */
static ssize_t new_policy(struct file *f, const char __user *data,
			  size_t len, loff_t *offset)
{
	struct ipe_policy *p = NULL;
	char *copy = NULL;
	int rc = 0;

	if (!file_ns_capable(f, &init_user_ns, CAP_MAC_ADMIN) ||
	    READ_ONCE(ipe_policy_locked)) {
		rc = -EPERM;
		goto out;
	}

	copy = memdup_user_nul(data, len);
	if (IS_ERR(copy)) {
		rc = PTR_ERR(copy);
		copy = NULL;
		goto out;
	}

	p = ipe_new_policy(NULL, 0, copy, len);
	if (IS_ERR(p)) {
		rc = PTR_ERR(p);
		goto out;
	}

	rc = ipe_new_policyfs_node(p);

out:
	kfree(copy);
	if (rc < 0) {
		ipe_free_policy(p);
		ipe_audit_policy_load(ERR_PTR(rc));
		return rc;
	}

	return len;
}

static const struct file_operations np_fops = {
	.write = new_policy,
};

static const struct file_operations audit_fops = {
	.write = setaudit,
	.read = getaudit,
};

static const struct file_operations enforce_fops = {
#ifndef CONFIG_IPE_ENFORCING_ONLY
	.write = setenforce,
#endif
	.read = getenforce,
};

static const struct file_operations one_way_control_fops = {
	.write = write_one_way_control,
	.read = read_one_way_control,
};

/**
 * ipe_init_securityfs() - Initialize IPE's securityfs tree at fsinit.
 *
 * Return: %0 on success. If an error occurs, the function will return
 * the -errno.
 */
int __init ipe_init_securityfs(void)
{
	umode_t enforce_mode = IS_ENABLED(CONFIG_IPE_ENFORCING_ONLY) ? 0400 : 0600;
	int rc = 0;
#ifdef CONFIG_SECURITY_IPE_LOCKDOWN
	const struct ipe_policy *ap;
#else
	struct ipe_policy *ap;
#endif
	struct dentry *dentry;

	if (!ipe_enabled)
		return -EOPNOTSUPP;

	root = securityfs_create_dir("ipe", NULL);
	if (IS_ERR(root)) {
		rc = PTR_ERR(root);
		goto fail;
	}

	dentry = securityfs_create_file("success_audit", 0600, root,
					    NULL, &audit_fops);
	if (IS_ERR(dentry)) {
		rc = PTR_ERR(dentry);
		goto err;
	}

	dentry = securityfs_create_file("enforce", enforce_mode, root, NULL,
					&enforce_fops);
	if (IS_ERR(dentry)) {
		rc = PTR_ERR(dentry);
		goto err;
	}

	policy_root = securityfs_create_dir("policies", root);
	if (IS_ERR(policy_root)) {
		rc = PTR_ERR(policy_root);
		goto err;
	}

	ap = rcu_access_pointer(ipe_active_policy);
	if (ap) {
		rc = ipe_new_policyfs_node(ap);
		if (rc)
			goto err;
	}

	dentry = securityfs_create_file("disable_boot_verified", 0600, root,
					&ipe_boot_verified_disabled, &one_way_control_fops);
	if (IS_ERR(dentry)) {
		rc = PTR_ERR(dentry);
		goto err;
	}

	if (!IS_ENABLED(CONFIG_SECURITY_IPE_LOCKDOWN)) {
		dentry = securityfs_create_file("new_policy", 0200, root, NULL, &np_fops);
		if (IS_ERR(dentry)) {
			rc = PTR_ERR(dentry);
			goto err;
		}

		dentry = securityfs_create_file("lock_policy", 0600, root,
						&ipe_policy_locked, &one_way_control_fops);
		if (IS_ERR(dentry)) {
			rc = PTR_ERR(dentry);
			goto err;
		}
	}

	return 0;
err:
	securityfs_remove(root);
fail:
	if (IS_ENABLED(CONFIG_SECURITY_IPE_LOCKDOWN))
		panic("IPE lockdown: failed to set up securityfs (%d)", rc);
	return rc;
}
