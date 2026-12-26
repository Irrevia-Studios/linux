// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/bpf.h>
#include <linux/efi.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/irrevia_boot_integrity.h>
#include <linux/irrevia_integrity.h>
#include <linux/lsm_hooks.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <asm/efi.h>

#include "roles.h"

static bool boot_integrity __ro_after_init;
static enum efi_secureboot_mode firmware_secure_boot __ro_after_init;

bool irrevia_boot_integrity_active(void)
{
	return boot_integrity;
}

#ifdef CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY
unsigned int irrevia_integrity_secure_boot(void)
{
	switch (firmware_secure_boot) {
	case efi_secureboot_mode_enabled:
		return IRREVIA_INTEGRITY_ENABLED;
	case efi_secureboot_mode_disabled:
		return IRREVIA_INTEGRITY_DISABLED;
	default:
		return efi_enabled(EFI_BOOT) ? IRREVIA_INTEGRITY_UNKNOWN :
					     IRREVIA_INTEGRITY_UNSUPPORTED;
	}
}
#endif

static void __init enable_boot_integrity(void)
{
	boot_integrity = true;
	set_module_sig_enforced();
	lock_kernel_down("Irrevia Boot Integrity", LOCKDOWN_CONFIDENTIALITY_MAX);
}

static int __init irrevia_boot_integrity_setup(char *value)
{
	if (!value || strcmp(value, "on"))
		return -EINVAL;
	enable_boot_integrity();
	return 0;
}
early_param("boot_integrity", irrevia_boot_integrity_setup);

#ifdef CONFIG_BPF_SYSCALL
static bool irrevia_bpf_system_type(enum bpf_prog_type type)
{
	switch (type) {
	case BPF_PROG_TYPE_SOCKET_FILTER:
	case BPF_PROG_TYPE_SCHED_CLS:
	case BPF_PROG_TYPE_SCHED_ACT:
	case BPF_PROG_TYPE_XDP:
	case BPF_PROG_TYPE_CGROUP_SKB:
	case BPF_PROG_TYPE_CGROUP_SOCK:
	case BPF_PROG_TYPE_LWT_IN:
	case BPF_PROG_TYPE_LWT_OUT:
	case BPF_PROG_TYPE_LWT_XMIT:
	case BPF_PROG_TYPE_SOCK_OPS:
	case BPF_PROG_TYPE_SK_SKB:
	case BPF_PROG_TYPE_CGROUP_DEVICE:
	case BPF_PROG_TYPE_SK_MSG:
	case BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
	case BPF_PROG_TYPE_LWT_SEG6LOCAL:
	case BPF_PROG_TYPE_LIRC_MODE2:
	case BPF_PROG_TYPE_SK_REUSEPORT:
	case BPF_PROG_TYPE_FLOW_DISSECTOR:
	case BPF_PROG_TYPE_CGROUP_SYSCTL:
	case BPF_PROG_TYPE_CGROUP_SOCKOPT:
	case BPF_PROG_TYPE_SK_LOOKUP:
	case BPF_PROG_TYPE_NETFILTER:
		return true;
	default:
		return false;
	}
}

static int irrevia_boot_bpf(int cmd, union bpf_attr *attr, unsigned int size,
			    bool kernel)
{
	if (!irrevia_boot_integrity_active())
		return 0;
	if (cmd == BPF_RAW_TRACEPOINT_OPEN)
		return -EPERM;
	if (cmd != BPF_PROG_LOAD)
		return 0;
	if (attr->prog_type == BPF_PROG_TYPE_LSM)
		return bpf_jit_is_closed() ? -EPERM : 0;
	return irrevia_bpf_system_type(attr->prog_type) ? 0 : -EPERM;
}

static int irrevia_boot_bpf_load(struct bpf_prog *prog, union bpf_attr *attr,
				 struct bpf_token *token, bool kernel)
{
	bool signed_program, trusted_loader;

	if (!irrevia_boot_integrity_active())
		return 0;

	signed_program = prog->aux->sig.verdict == BPF_SIG_VERIFIED &&
			 prog->aux->sig.keyring_type == BPF_SIG_KEYRING_BUILTIN;
	trusted_loader = irrevia_cred_loads_bpf(current_cred());

	if (prog->type == BPF_PROG_TYPE_LSM) {
		if (bpf_jit_is_closed())
			return -EPERM;
	} else if (!irrevia_bpf_system_type(prog->type)) {
		return -EPERM;
	}
	return signed_program || trusted_loader ? 0 : -EKEYREJECTED;
}

static struct security_hook_list irrevia_boot_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(bpf, irrevia_boot_bpf),
	LSM_HOOK_INIT(bpf_prog_load, irrevia_boot_bpf_load),
};
#endif

static const struct lsm_id irrevia_boot_lsmid = {
	.name = "irrevia_boot_integrity",
	.id = LSM_ID_IRREVIA_BOOT_INTEGRITY,
};

static int __init irrevia_boot_init(void)
{
#ifdef CONFIG_EFI
	firmware_secure_boot = arch_efi_boot_mode;
	if (firmware_secure_boot == efi_secureboot_mode_enabled)
		enable_boot_integrity();
#endif
#ifdef CONFIG_BPF_SYSCALL
	security_add_hooks(irrevia_boot_hooks, ARRAY_SIZE(irrevia_boot_hooks),
			   &irrevia_boot_lsmid);
#endif
	return 0;
}

static int __init irrevia_boot_check_rodata(void)
{
	if (irrevia_boot_integrity_active() && !rodata_enabled)
		panic("Irrevia Boot Integrity requires read-only kernel data");
	return 0;
}
early_initcall(irrevia_boot_check_rodata);

#ifdef CONFIG_EFI
static int __init irrevia_boot_read_secure_boot(void)
{
	if (firmware_secure_boot != efi_secureboot_mode_unset ||
	    !efi_enabled(EFI_BOOT) || !efi_enabled(EFI_RUNTIME_SERVICES) ||
	    !efi_rt_services_supported(EFI_RT_SUPPORTED_GET_VARIABLE) ||
	    !efi.get_variable)
		return 0;

	firmware_secure_boot = efi_get_secureboot_mode(efi.get_variable);
	if (firmware_secure_boot != efi_secureboot_mode_enabled ||
	    irrevia_boot_integrity_active())
		return 0;

	enable_boot_integrity();
	return irrevia_boot_check_rodata();
}
/* The EFI runtime workqueue is initialized at postcore_initcall. */
postcore_initcall_sync(irrevia_boot_read_secure_boot);
#endif

static int irrevia_boot_status_show(struct seq_file *seq, void *unused)
{
	const char *state = "unknown";

	if (firmware_secure_boot == efi_secureboot_mode_enabled)
		state = "enabled";
	else if (firmware_secure_boot == efi_secureboot_mode_disabled)
		state = "disabled";
	seq_printf(seq, "firmware_secure_boot %s\nactive %u\nno_new_privs %u\n",
		   state, irrevia_boot_integrity_active(),
		   IS_ENABLED(CONFIG_IRREVIA_BOOT_NO_NEW_PRIVS));
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(irrevia_boot_status);

static int __init irrevia_boot_securityfs(void)
{
	return PTR_ERR_OR_ZERO(securityfs_create_file("irrevia_boot_integrity", 0444,
						     NULL, NULL, &irrevia_boot_status_fops));
}

DEFINE_EARLY_LSM(irrevia_boot_integrity) = {
	.id = &irrevia_boot_lsmid,
	.init = irrevia_boot_init,
	.initcall_fs = irrevia_boot_securityfs,
};
