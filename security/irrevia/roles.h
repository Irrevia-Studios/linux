/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2026 Irrevia Studios */
#ifndef _SECURITY_IRREVIA_ROLES_H
#define _SECURITY_IRREVIA_ROLES_H

#include <linux/types.h>

struct cred;
struct linux_binprm;
struct pid;
struct task_struct;
struct irrevia_broker_grant;
struct irrevia_grants;

int irrevia_cred_identity(const struct cred *cred, bool pid1, int ptrace_observed,
			  char **identity);

#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
bool irrevia_broker_cred_matches(const struct cred *cred, struct pid *pid,
				 const struct cred *owner);
bool irrevia_broker_ready(void);
u64 irrevia_broker_generation(void);

#ifdef CONFIG_SECURITY_IRREVIA_APP_GRANTS
bool irrevia_broker_server_profile(void);
bool irrevia_broker_system_wx_allowed(const u8 *image);
bool irrevia_cred_kvm_eligible(const struct cred *cred);
void irrevia_broker_report_native(struct irrevia_grants *grants, unsigned int permission);
int irrevia_broker_wait_native(struct irrevia_grants *grants, unsigned int permission);
#endif

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
int irrevia_report_current_image(const struct cred *cred, u8 *digest);
int irrevia_integrity_set_grant(struct task_struct *task, const struct cred *cred,
				const struct irrevia_broker_grant *request);
#endif
#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT
int irrevia_broker_enroll(void);
#endif
#endif

#ifdef CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES
bool irrevia_cred_has_host_role(const struct cred *cred);
bool irrevia_cred_loads_bpf(const struct cred *cred);
#else
static inline bool irrevia_cred_loads_bpf(const struct cred *cred)
{
	return false;
}
#endif

#ifdef CONFIG_SECURITY_IRREVIA_HOST_DATA_INTEGRITY
bool irrevia_cred_reads_untrusted(const struct cred *cred);
#endif

#ifdef CONFIG_SECURITY_IRREVIA_HOST_INTEGRITY
int irrevia_host_integrity_check_exec(const struct linux_binprm *bprm);
#else
static inline int irrevia_host_integrity_check_exec(const struct linux_binprm *bprm)
{
	return 0;
}
#endif

#endif
