/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SECURITY_IRREVIA_ROLES_H
#define _SECURITY_IRREVIA_ROLES_H

#include <linux/types.h>

struct cred;
struct linux_binprm;

int irrevia_cred_identity(const struct cred *cred, bool pid1, char **identity);

#ifdef CONFIG_SECURITY_IRREVIA_HOST_INTEGRITY
bool irrevia_cred_has_host_role(const struct cred *cred);
int irrevia_host_integrity_check_exec(const struct linux_binprm *bprm);
#else
static inline int irrevia_host_integrity_check_exec(const struct linux_binprm *bprm)
{
	return 0;
}
#endif

#endif
