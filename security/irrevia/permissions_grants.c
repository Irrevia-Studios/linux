// SPDX-License-Identifier: GPL-2.0

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
#include <linux/user_namespace.h>

#include "permissions_grants.h"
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
			   const struct irrevia_broker_grant *request)
{
	struct irrevia_grant *grant;

	if (!request->permission || request->permission > ARRAY_SIZE(grants->grants))
		return -EINVAL;
	if (!grants || grants->instance != request->instance)
		return -ESTALE;

	guard(spinlock)(&grants->lock);
	if (grants->generation != request->grant_generation)
		return -ESTALE;
	if (request->expires_boottime_ns &&
	    request->expires_boottime_ns <= ktime_get_boottime_ns())
		return -ETIME;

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
