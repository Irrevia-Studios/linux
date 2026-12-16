/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SECURITY_IRREVIA_ROLES_H
#define _SECURITY_IRREVIA_ROLES_H

#include <linux/types.h>

struct cred;
struct linux_binprm;
struct pid;

int irrevia_cred_identity(const struct cred *cred, bool pid1, int ptrace_observed,
			  char **identity);

#ifdef CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER
bool irrevia_broker_cred_matches(const struct cred *cred, struct pid *pid,
				 const struct cred *owner);
bool irrevia_broker_ready(void);
u64 irrevia_broker_generation(void);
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
