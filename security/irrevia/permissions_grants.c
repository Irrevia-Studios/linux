// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/random.h>
#include <linux/refcount.h>
#include <linux/sched/user.h>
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
	u64 account_generation;
	u64 next_event;
	u64 revision;
	bool denied;
};

struct irrevia_grants {
	refcount_t refs;
	spinlock_t lock;
	struct user_namespace *user_ns;
	kuid_t uid;
	struct user_struct *account;
	u64 instance;
	u64 generation;
	struct irrevia_grant grants[IRREVIA_PERMISSION_KVM];
	struct list_head account_node;
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	struct irrevia_storage_scopes storage;
	u8 storage_instance[IRREVIA_STORAGE_APP_ID_LEN];
#endif
};

static atomic64_t instance_sequence = ATOMIC64_INIT(0);

struct irrevia_grants *irrevia_grants_alloc(const struct cred *cred, kuid_t account)
{
	struct irrevia_grants *grants;

	grants = kzalloc_obj(*grants, GFP_KERNEL_ACCOUNT);
	if (!grants)
		return NULL;
	grants->account = alloc_uid(account);
	if (!grants->account) {
		kfree(grants);
		return NULL;
	}

	refcount_set(&grants->refs, 1);
	spin_lock_init(&grants->lock);
	grants->user_ns = get_user_ns(cred->user_ns);
	grants->uid = cred->euid;
	grants->instance = atomic64_inc_return(&instance_sequence);
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	INIT_LIST_HEAD(&grants->storage.rules);
	get_random_bytes(grants->storage_instance, sizeof(grants->storage_instance));
#endif
	scoped_guard(spinlock_irqsave, &grants->account->irrevia_grants_lock)
		list_add(&grants->account_node, &grants->account->irrevia_grants);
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
#endif

		scoped_guard(spinlock_irqsave, &grants->account->irrevia_grants_lock)
			list_del(&grants->account_node);
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
		list_for_each_entry_safe(rule, next, &grants->storage.rules, node) {
			list_del_rcu(&rule->node);
			irrevia_storage_rule_retire(rule);
		}
#endif
		put_user_ns(grants->user_ns);
		free_uid(grants->account);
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
			   struct task_struct *task, const struct cred *cred, bool deny)
{
	struct irrevia_grant *grant;
	bool process_grant = IS_ENABLED(CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY) &&
			     request->permission == IRREVIA_PERMISSION_INTEGRITY_REPORT;

	if (!request->permission || request->permission > ARRAY_SIZE(grants->grants) ||
	    (request->permission == IRREVIA_PERMISSION_INTEGRITY_REPORT && !process_grant))
		return -EINVAL;
	if (deny && (process_grant || !request->expires_boottime_ns))
		return -EINVAL;
	if (request->permission == IRREVIA_PERMISSION_KVM && !irrevia_cred_kvm_eligible(cred))
		return -EACCES;
	if (irrevia_cred_has_host_role(cred) && request->permission != IRREVIA_PERMISSION_KVM)
		return -EACCES;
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
	grant->account_generation = atomic64_read(&grants->account->irrevia_account_generation);
	grant->revision++;
	grant->denied = deny;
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
	if (grant.denied || grant.expires_boottime_ns <= ktime_get_boottime_ns() ||
	    grant.account_generation != atomic64_read(&grants->account->irrevia_account_generation))
		return -EACCES;
	generation = irrevia_broker_generation();
	return generation && generation == grant.policy_generation ? 0 : -EACCES;
}

bool irrevia_grants_native_denied(struct irrevia_grants *grants, unsigned int permission, u64 policy)
{
	struct irrevia_grant *grant;

	if (!grants || !permission || permission > ARRAY_SIZE(grants->grants))
		return true;
	guard(spinlock)(&grants->lock);
	grant = &grants->grants[permission - 1];
	return grant->denied && grant->policy_generation == policy &&
	       grant->expires_boottime_ns > ktime_get_boottime_ns() &&
	       grant->account_generation == irrevia_grants_account_generation(grants);
}

bool irrevia_grants_native_event(struct irrevia_grants *grants,
				struct irrevia_broker_native_event *event)
{
	struct irrevia_grant *grant;
	u64 now = ktime_get_boottime_ns();

	if (!grants || !event->permission || event->permission > ARRAY_SIZE(grants->grants))
		return false;
	guard(spinlock)(&grants->lock);
	grant = &grants->grants[event->permission - 1];
	if (now < grant->next_event)
		return false;
	grant->next_event = now + NSEC_PER_SEC;
	event->instance = grants->instance;
	event->grant_generation = grants->generation;
	return true;
}

u64 irrevia_grants_native_revision(struct irrevia_grants *grants, unsigned int permission)
{
	if (WARN_ON_ONCE(!permission || permission > ARRAY_SIZE(grants->grants)))
		return 0;
	guard(spinlock)(&grants->lock);
	return grants->grants[permission - 1].revision;
}

u64 irrevia_grants_account_generation(const struct irrevia_grants *grants)
{
	return atomic64_read(&grants->account->irrevia_account_generation);
}

kuid_t irrevia_grants_account_uid(const struct irrevia_grants *grants)
{
	return grants->account->uid;
}

static void irrevia_revoke_account(struct user_struct *user)
{
	struct irrevia_grants *grants;
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	struct irrevia_storage_rule *rule, *next;
	LIST_HEAD(retired);
#endif
	unsigned int i;

	scoped_guard(spinlock_irqsave, &user->irrevia_grants_lock) {
		atomic64_inc(&user->irrevia_account_generation);
		list_for_each_entry(grants, &user->irrevia_grants, account_node) {
			guard(spinlock)(&grants->lock);

			/* Reject identity snapshots and queued requests taken before reset. */
			grants->generation++;
			for (i = 0; i < ARRAY_SIZE(grants->grants); i++)
				grants->grants[i].next_event = 0;
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
			list_for_each_entry_safe(rule, next, &grants->storage.rules, node) {
				list_del_rcu(&rule->node);
				list_add(&rule->retired, &retired);
			}
			grants->storage.count = 0;
			grants->storage.next_event = 0;
#endif
		}
	}
#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
	if (list_empty(&retired))
		return;
	synchronize_rcu();
	list_for_each_entry_safe(rule, next, &retired, retired) {
		path_put(&rule->path);
		kfree(rule);
	}
#endif
}

int irrevia_grants_clear_account(u32 uid)
{
	kuid_t account = make_kuid(&init_user_ns, uid);
	struct user_struct *user;

	if (!uid_valid(account))
		return -EINVAL;
	user = find_user(account);
	if (user) {
		irrevia_revoke_account(user);
		free_uid(user);
	}
	return 0;
}

#ifdef CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE
static int irrevia_storage_rule_update(struct irrevia_grants *grants,
					const struct irrevia_broker_file_grant *request,
					const struct path *path, struct irrevia_storage_rule *new)
{
	struct irrevia_storage_rule *rule, *next, *match = NULL;
	u64 now = ktime_get_boottime_ns();
	u64 account_generation;

	guard(spinlock)(&grants->lock);
	if (grants->generation != request->grant_generation)
		return -ESTALE;
	if (new && new->expires <= now)
		return -ETIME;
	account_generation = atomic64_read(&grants->account->irrevia_account_generation);
	if (new)
		new->account_generation = account_generation;

	list_for_each_entry_safe(rule, next, &grants->storage.rules, node) {
		if (rule->path.dentry == path->dentry) {
			match = rule;
			continue;
		}
		if (rule->policy_generation != request->policy_generation ||
		    rule->account_generation != account_generation || rule->expires <= now) {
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
	if (request->owner_uid != __kuid_val(irrevia_grants_account_uid(grants)) ||
	    !memchr_inv(request->app_id, 0, sizeof(request->app_id)) ||
	    (grants->user_ns != &init_user_ns &&
	     !memchr_inv(request->scope_id, 0, sizeof(request->scope_id))))
		return -EINVAL;

	guard(spinlock)(&grants->lock);
	if (grants->generation != request->grant_generation)
		return -ESTALE;
	if (grants->storage.owner_bound) {
		const struct irrevia_storage_owner *owner = &grants->storage.owner;

		/* A restarted broker can recover the exact published binding. */
		if (owner->uid == cpu_to_le32(request->owner_uid) &&
		    !memcmp(owner->principal, request->app_id, sizeof(request->app_id)) &&
		    !memcmp(owner->scope_id, request->scope_id, sizeof(request->scope_id)))
			return 0;
		return -EALREADY;
	}
	if (grants->storage.issued)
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

void irrevia_storage_instance_owner(const struct irrevia_grants *grants,
				    struct irrevia_storage_owner *owner)
{
	memset(owner, 0, sizeof(*owner));
	owner->uid = cpu_to_le32(__kuid_val(irrevia_grants_account_uid(grants)));
	owner->kind = IRREVIA_STORAGE_OWNER_INSTANCE;
	memcpy(owner->principal, grants->storage_instance, sizeof(grants->storage_instance));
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
	if (!irrevia_storage_dentry_managed(path->dentry) && !irrevia_broker_server_profile())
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
	u64 account_generation = atomic64_read(&grants->account->irrevia_account_generation);

	list_for_each_entry_rcu(rule, &grants->storage.rules, node) {
		struct dentry *root = rule->path.dentry;

		if (rule->policy_generation != policy_generation ||
		    rule->account_generation != account_generation || rule->expires <= now ||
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
