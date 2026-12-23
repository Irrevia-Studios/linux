/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2026 Irrevia Studios */
#ifndef _SECURITY_IRREVIA_PERMISSIONS_GRANTS_H
#define _SECURITY_IRREVIA_PERMISSIONS_GRANTS_H

#include <linux/types.h>
#include <uapi/linux/irrevia.h>

struct cred;
struct irrevia_grants;
struct task_struct;

struct irrevia_grants *irrevia_grants_alloc(const struct cred *cred, kuid_t account);
void irrevia_grants_get(struct irrevia_grants *grants);
void irrevia_grants_put(struct irrevia_grants *grants);
struct irrevia_grants *irrevia_cred_grants(const struct cred *cred);
void irrevia_grants_identity(struct irrevia_grants *grants, u64 *instance,
			     u64 *generation);
int irrevia_grants_update(struct irrevia_grants *grants,
			   const struct irrevia_broker_grant *request,
			   struct task_struct *task, const struct cred *cred, bool deny);
int irrevia_grants_check(struct irrevia_grants *grants, unsigned int permission);
bool irrevia_grants_native_event(struct irrevia_grants *grants,
				struct irrevia_broker_native_event *event);
u64 irrevia_grants_native_revision(struct irrevia_grants *grants, unsigned int permission);
u64 irrevia_grants_account_generation(const struct irrevia_grants *grants);
kuid_t irrevia_grants_account_uid(const struct irrevia_grants *grants);
bool irrevia_grants_native_denied(struct irrevia_grants *grants, unsigned int permission, u64 policy);
int irrevia_grants_clear_account(u32 uid);
bool irrevia_grants_match(const struct irrevia_grants *grants, const struct cred *cred);

#endif
