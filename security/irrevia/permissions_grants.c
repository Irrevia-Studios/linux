// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
#include <linux/user_namespace.h>

#include "permissions_grants.h"
#include "permissions_storage.h"
#include "roles.h"

struct irrevia_grant {
	u64 policy_generation;
	u64 expires_boottime_ns;
};

struct irrevia_grants {
	refcount_t refs;
	spinlock_t lock;
	struct user_namespace *user_ns;
	kuid_t uid;
	u64 instance;
	u64 generation;
	struct irrevia_grant grants[IRREVIA_PERMISSION_EXEC_MEMORY];
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	struct irrevia_storage_scopes storage;
#endif
};

static atomic64_t instance_sequence = ATOMIC64_INIT(0);

struct irrevia_grants *irrevia_grants_alloc(const struct cred *cred)
{
	struct irrevia_grants *grants;

	grants = kzalloc_obj(*grants, GFP_KERNEL_ACCOUNT);
	if (!grants)
		return NULL;

	refcount_set(&grants->refs, 1);
	spin_lock_init(&grants->lock);
	grants->user_ns = get_user_ns(cred->user_ns);
	grants->uid = cred->euid;
	grants->instance = atomic64_inc_return(&instance_sequence);
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	INIT_LIST_HEAD(&grants->storage.rules);
#endif
	return grants;
}

void irrevia_grants_get(struct irrevia_grants *grants)
{
	if (grants)
		refcount_inc(&grants->refs);
}

void irrevia_grants_put(struct irrevia_grants *grants)
{
	if (grants && refcount_dec_and_test(&grants->refs)) {
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
		struct irrevia_storage_rule *rule, *next;

		list_for_each_entry_safe(rule, next, &grants->storage.rules, node) {
			list_del_rcu(&rule->node);
			irrevia_storage_rule_retire(rule);
		}
#endif
		put_user_ns(grants->user_ns);
		kfree(grants);
	}
}

bool irrevia_grants_match(const struct irrevia_grants *grants, const struct cred *cred)
{
	return grants && grants->user_ns == cred->user_ns && uid_eq(grants->uid, cred->euid);
}

void irrevia_grants_identity(struct irrevia_grants *grants, u64 *instance,
			     u64 *generation)
{
	guard(spinlock)(&grants->lock);
	*instance = grants->instance;
	*generation = grants->generation;
}

int irrevia_grants_update(struct irrevia_grants *grants,
			   const struct irrevia_broker_grant *request,
			   struct task_struct *task, const struct cred *cred)
{
	struct irrevia_grant *grant;
	bool process_grant = IS_ENABLED(CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY) &&
			     request->permission == IRREVIA_PERMISSION_INTEGRITY_REPORT;

	if (!request->permission ||
	    (request->permission > ARRAY_SIZE(grants->grants) && !process_grant))
		return -EINVAL;
	if (!grants || grants->instance != request->instance)
		return -ESTALE;

	guard(spinlock)(&grants->lock);
	if (grants->generation != request->grant_generation)
		return -ESTALE;
	if (request->expires_boottime_ns &&
	    request->expires_boottime_ns <= ktime_get_boottime_ns())
		return -ETIME;

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
	if (process_grant) {
		int ret = irrevia_integrity_set_grant(task, cred, request);

		if (!ret)
			grants->generation++;
		return ret;
	}
#endif
	grant = &grants->grants[request->permission - 1];
	grant->policy_generation = request->policy_generation;
	grant->expires_boottime_ns = request->expires_boottime_ns;
	grants->generation++;
	return 0;
}

int irrevia_grants_check(struct irrevia_grants *grants, unsigned int permission)
{
	struct irrevia_grant grant;
	u64 generation;

	if (!grants || !permission || permission > ARRAY_SIZE(grants->grants))
		return -EACCES;

	scoped_guard(spinlock, &grants->lock)
		grant = grants->grants[permission - 1];
	if (grant.expires_boottime_ns <= ktime_get_boottime_ns())
		return -EACCES;
	generation = irrevia_broker_generation();
	return generation && generation == grant.policy_generation ? 0 : -EACCES;
}

#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
static int irrevia_storage_rule_update(struct irrevia_grants *grants,
					const struct irrevia_broker_file_grant *request,
					const struct path *path, struct irrevia_storage_rule *new)
{
	struct irrevia_storage_rule *rule, *next, *match = NULL;
	u64 now = ktime_get_boottime_ns();

	guard(spinlock)(&grants->lock);
	if (grants->generation != request->grant_generation)
		return -ESTALE;
	if (new && new->expires <= now)
		return -ETIME;

	list_for_each_entry_safe(rule, next, &grants->storage.rules, node) {
		if (rule->path.dentry == path->dentry) {
			match = rule;
			continue;
		}
		if (rule->policy_generation != request->policy_generation || rule->expires <= now) {
			list_del_rcu(&rule->node);
			grants->storage.count--;
			irrevia_storage_rule_retire(rule);
		}
	}

	if (match) {
		if (new) {
			list_replace_rcu(&match->node, &new->node);
		} else {
			list_del_rcu(&match->node);
			grants->storage.count--;
		}
		irrevia_storage_rule_retire(match);
	} else if (new) {
		if (grants->storage.count == IRREVIA_STORAGE_RULE_LIMIT)
			return -ENOSPC;
		list_add_rcu(&new->node, &grants->storage.rules);
		grants->storage.count++;
	}
	if (new)
		grants->storage.issued = true;
	grants->generation++;
	return 0;
}

int irrevia_storage_bind_owner(struct irrevia_grants *grants,
			       const struct irrevia_broker_file_owner *request)
{
	if (!grants || grants->instance != request->instance)
		return -ESTALE;
	if (!uid_valid(make_kuid(&init_user_ns, request->owner_uid)) ||
	    !memchr_inv(request->app_id, 0, sizeof(request->app_id)) ||
	    (grants->user_ns != &init_user_ns &&
	     !memchr_inv(request->scope_id, 0, sizeof(request->scope_id))))
		return -EINVAL;

	guard(spinlock)(&grants->lock);
	if (grants->generation != request->grant_generation)
		return -ESTALE;
	if (grants->storage.owner_bound || grants->storage.issued)
		return -EALREADY;
	grants->storage.owner.uid = cpu_to_le32(request->owner_uid);
	grants->storage.owner.kind = IRREVIA_STORAGE_OWNER_BROKER;
	memcpy(grants->storage.owner.principal, request->app_id, sizeof(request->app_id));
	memcpy(grants->storage.owner.scope_id, request->scope_id, sizeof(request->scope_id));
	/* Publish the immutable owner binding to lockless ownership checks. */
	smp_store_release(&grants->storage.owner_bound, true);
	grants->generation++;
	return 0;
}

bool irrevia_storage_get_bound_owner(const struct irrevia_grants *grants,
				     struct irrevia_storage_owner *owner)
{
	/* Pair with publication in irrevia_storage_bind_owner(). */
	if (!smp_load_acquire(&grants->storage.owner_bound))
		return false;
	*owner = grants->storage.owner;
	return true;
}

int irrevia_storage_set_rule(struct irrevia_grants *grants,
			     const struct irrevia_broker_file_grant *request,
			     const struct path *path)
{
	struct irrevia_storage_rule *rule = NULL;
	int ret;

	if (!grants || grants->instance != request->instance)
		return -ESTALE;
	if (request->access & ~(IRREVIA_FILE_READ | IRREVIA_FILE_WRITE | IRREVIA_FILE_CREATE) ||
	    request->mode > IRREVIA_FILE_GRANT_FULL ||
	    (!!request->mode != !!request->expires_boottime_ns))
		return -EINVAL;
	if ((request->mode >= IRREVIA_FILE_GRANT_LIMITED) != !!request->access)
		return -EINVAL;
	if (!irrevia_storage_managed(path->dentry->d_sb))
		return -EINVAL;
	if (request->mode == IRREVIA_FILE_GRANT_LIMITED && !d_is_dir(path->dentry))
		return -ENOTDIR;

	if (request->mode) {
		rule = kzalloc_obj(*rule, GFP_KERNEL_ACCOUNT);
		if (!rule)
			return -ENOMEM;
		rule->path = *path;
		path_get(&rule->path);
		rule->policy_generation = request->policy_generation;
		rule->expires = request->expires_boottime_ns;
		rule->mode = request->mode;
		rule->access = request->access;
	}
	ret = irrevia_storage_rule_update(grants, request, path, rule);
	if (ret && rule) {
		path_put(&rule->path);
		kfree(rule);
	}
	return ret;
}

static const struct irrevia_storage_rule *irrevia_storage_lookup(struct irrevia_grants *grants,
								struct dentry *dentry,
								u64 policy_generation)
{
	const struct irrevia_storage_rule *rule, *best = NULL;
	u64 now = ktime_get_boottime_ns();

	list_for_each_entry_rcu(rule, &grants->storage.rules, node) {
		struct dentry *root = rule->path.dentry;

		if (rule->policy_generation != policy_generation || rule->expires <= now ||
		    root->d_sb != dentry->d_sb)
			continue;
		if (dentry != root && (!d_is_dir(root) || !is_subdir(dentry, root)))
			continue;
		if (rule->mode == IRREVIA_FILE_GRANT_DENY)
			return rule;
		if (!best || is_subdir(root, best->path.dentry))
			best = rule;
	}
	return best;
}

enum irrevia_file_grant_mode irrevia_storage_rule_lookup(struct irrevia_grants *grants,
							 struct dentry *dentry,
							 unsigned int access,
							 u64 policy_generation)
{
	const struct irrevia_storage_rule *rule;
	unsigned int seq;

	guard(rcu)();
	do {
		seq = read_seqbegin(&rename_lock);
		rule = irrevia_storage_lookup(grants, dentry, policy_generation);
	} while (read_seqretry(&rename_lock, seq));
	if (!rule || (rule->mode != IRREVIA_FILE_GRANT_DENY && (access & ~rule->access)))
		return IRREVIA_FILE_GRANT_REVOKE;
	return rule->mode;
}

bool irrevia_storage_event_snapshot(struct irrevia_grants *grants,
				     struct irrevia_broker_file_event *event)
{
	u64 now = ktime_get_boottime_ns();

	guard(spinlock)(&grants->lock);
	if (now < grants->storage.next_event)
		return false;
	grants->storage.next_event = now + 20 * NSEC_PER_MSEC;
	event->instance = grants->instance;
	event->grant_generation = grants->generation;
	return true;
}
#endif
