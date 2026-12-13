// SPDX-License-Identifier: GPL-2.0

#include <linux/efi.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/irrevia_boot_integrity.h>
#include <linux/lsm_hooks.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <uapi/linux/bpf.h>
#include <asm/efi.h>

static bool boot_integrity __ro_after_init;
static enum efi_secureboot_mode firmware_secure_boot __ro_after_init;

bool irrevia_boot_integrity_active(void)
{
	return boot_integrity;
}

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
static int irrevia_boot_bpf(int cmd, union bpf_attr *attr, unsigned int size,
			    bool kernel)
{
	if (!irrevia_boot_integrity_active())
		return 0;
	if (cmd == BPF_RAW_TRACEPOINT_OPEN)
		return -EPERM;
	if (cmd != BPF_PROG_LOAD)
		return 0;
	switch (attr->prog_type) {
	case BPF_PROG_TYPE_KPROBE:
	case BPF_PROG_TYPE_TRACEPOINT:
	case BPF_PROG_TYPE_PERF_EVENT:
	case BPF_PROG_TYPE_RAW_TRACEPOINT:
	case BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE:
	case BPF_PROG_TYPE_TRACING:
	case BPF_PROG_TYPE_STRUCT_OPS:
	case BPF_PROG_TYPE_EXT:
	case BPF_PROG_TYPE_LSM:
	case BPF_PROG_TYPE_SYSCALL:
		return -EPERM;
	default:
		return 0;
	}
}
static struct security_hook_list irrevia_boot_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(bpf, irrevia_boot_bpf),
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
