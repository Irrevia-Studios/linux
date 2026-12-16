/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_IRREVIA_H
#define _UAPI_LINUX_IRREVIA_H

#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/hash_info.h>

struct irrevia_broker_identity {
	__s32 pidfd;
	__u32 size;		/* Buffer bytes in; required bytes including NUL out. */
	__aligned_u64 buffer;
};

#define IRREVIA_BROKER_READY	_IO(0xe6, 0)
#define IRREVIA_BROKER_IDENTITY	_IOWR(0xe6, 1, struct irrevia_broker_identity)

#define IRREVIA_ROOT_TICKET_PURPOSE "IRREVIA-ROOT-1"
#define IRREVIA_ROOT_NONCE_LEN 32

struct irrevia_root_ticket_v1 {
	__u8 purpose[16];
	__le32 generation;
	__u8 deployment_id[32];
	__u8 release[65];
	__u8 root_hash_algo;
	__u8 reserved[2];
	__u8 root_hash[64];
	__u8 nonce_sha384[48];
	__u8 hardware_commitment[48];
	__u8 endorsement_commitment[48];
};

struct irrevia_root_ticket_submit {
	__aligned_u64 cms;
	__u32 cms_size;
	__u32 flags;
	__u8 nonce[IRREVIA_ROOT_NONCE_LEN];
};

#define IRREVIA_ROOT_SUBMIT_TICKET _IOW(0xe6, 2, struct irrevia_root_ticket_submit)

enum irrevia_permission {
	IRREVIA_PERMISSION_CAMERA = 1,
	IRREVIA_PERMISSION_MICROPHONE = 2,
	IRREVIA_PERMISSION_USER_NAMESPACE = 3,
	IRREVIA_PERMISSION_EXEC_MEMORY = 4,
	IRREVIA_PERMISSION_INTEGRITY_REPORT = 5,
};

struct irrevia_broker_grant {
	__s32 pidfd;
	__u32 permission;
	__aligned_u64 instance;
	__aligned_u64 policy_generation;
	__aligned_u64 grant_generation;
	__aligned_u64 expires_boottime_ns;	/* Zero revokes the grant. */
};

#define IRREVIA_BROKER_SET_GRANT _IOW(0xe6, 3, struct irrevia_broker_grant)
#define IRREVIA_BROKER_RESET_GRANTS _IO(0xe6, 4)

#define IRREVIA_STORAGE_KEY_LEN 32
#define IRREVIA_STORAGE_APP_ID_LEN 32
#define IRREVIA_STORAGE_SCOPE_ID_LEN 32
#define IRREVIA_STORAGE_PERSISTENT_OWNER (1U << 0)

struct irrevia_broker_storage {
	__s32 rootfd;
	__u32 flags;
	__u8 owner_key[IRREVIA_STORAGE_KEY_LEN];
};

enum irrevia_file_grant_mode {
	IRREVIA_FILE_GRANT_REVOKE,
	IRREVIA_FILE_GRANT_DENY,
	IRREVIA_FILE_GRANT_LIMITED,
	IRREVIA_FILE_GRANT_FULL,
};

struct irrevia_broker_file_grant {
	__s32 pidfd;
	__s32 targetfd;
	__u32 mode;
	__u32 access;
	__aligned_u64 instance;
	__aligned_u64 policy_generation;
	__aligned_u64 grant_generation;
	__aligned_u64 expires_boottime_ns;
};

#define IRREVIA_FILE_READ	(1U << 0)
#define IRREVIA_FILE_WRITE	(1U << 1)
#define IRREVIA_FILE_CREATE	(1U << 2)

enum irrevia_file_event_reason {
	IRREVIA_FILE_EVENT_NO_GRANT = 1,
	IRREVIA_FILE_EVENT_UNKNOWN_OWNER,
	IRREVIA_FILE_EVENT_OTHER_OWNER,
};

struct irrevia_broker_file_event {
	__s32 pidfd;
	__s32 targetfd;
	__u32 access;
	__u32 reason;
	__aligned_u64 instance;
	__aligned_u64 policy_generation;
	__aligned_u64 grant_generation;
};

struct irrevia_broker_file_owner {
	__s32 pidfd;
	__u32 owner_uid;
	__aligned_u64 instance;
	__aligned_u64 policy_generation;
	__aligned_u64 grant_generation;
	__u8 app_id[IRREVIA_STORAGE_APP_ID_LEN];
	__u8 scope_id[IRREVIA_STORAGE_SCOPE_ID_LEN];
};

#define IRREVIA_BROKER_MANAGE_STORAGE _IOW(0xe6, 5, struct irrevia_broker_storage)
#define IRREVIA_BROKER_SET_FILE_GRANT _IOW(0xe6, 6, struct irrevia_broker_file_grant)
#define IRREVIA_BROKER_NEXT_FILE_EVENT _IOR(0xe6, 7, struct irrevia_broker_file_event)
#define IRREVIA_BROKER_BIND_FILE_OWNER _IOW(0xe6, 8, struct irrevia_broker_file_owner)

#define IRREVIA_INTEGRITY_VERSION	1
#define IRREVIA_INTEGRITY_VERSION_2	2
#define IRREVIA_INTEGRITY_MAX_PROCESSES	32
#define IRREVIA_INTEGRITY_MAX_MODULES	32
#define IRREVIA_INTEGRITY_MAX_ASSIGNMENTS	16
#define IRREVIA_INTEGRITY_RELEASE_LEN	65
#define IRREVIA_INTEGRITY_BUILD_ID_LEN	20
#define IRREVIA_INTEGRITY_IMAGE_ID_LEN	48
#define IRREVIA_INTEGRITY_MODULE_NAME_LEN	64

enum irrevia_integrity_state {
	IRREVIA_INTEGRITY_UNKNOWN,
	IRREVIA_INTEGRITY_UNSUPPORTED,
	IRREVIA_INTEGRITY_DISABLED,
	IRREVIA_INTEGRITY_ENABLED,
};

enum irrevia_integrity_lockdown {
	IRREVIA_INTEGRITY_LOCKDOWN_UNAVAILABLE,
	IRREVIA_INTEGRITY_LOCKDOWN_NONE,
	IRREVIA_INTEGRITY_LOCKDOWN_INTEGRITY,
	IRREVIA_INTEGRITY_LOCKDOWN_CONFIDENTIALITY,
};

#define IRREVIA_REPORT_PROCESSES_TRUNCATED	(1U << 0)
#define IRREVIA_REPORT_MODULES_TRUNCATED		(1U << 1)
#define IRREVIA_REPORT_STALE			(1U << 2)
#define IRREVIA_REPORT_DMA_INCOMPLETE		(1U << 3)
#define IRREVIA_REPORT_CALLER_OBSERVED		(1U << 4)

#define IRREVIA_MODULE_OUT_OF_TREE	(1U << 0)
#define IRREVIA_MODULE_UNSIGNED		(1U << 1)

struct irrevia_integrity_process_v1 {
	__u32 id;		/* One-based index in this snapshot. */
	__s32 pid;		/* Thread-group ID in the caller's PID namespace. */
	__u32 ptrace_observed;
	__u32 enrolled;
};

struct irrevia_integrity_module_v1 {
	__u32 signature_verified;
	__u32 flags;
	__u8 name[IRREVIA_INTEGRITY_MODULE_NAME_LEN];
};

enum irrevia_integrity_dma_domain {
	IRREVIA_DMA_DOMAIN_UNKNOWN,
	IRREVIA_DMA_DOMAIN_PAGING,
	IRREVIA_DMA_DOMAIN_IDENTITY,
	IRREVIA_DMA_DOMAIN_BLOCKED,
};

struct irrevia_integrity_assignment_v1 {
	__u16 segment;
	__u8 bus;
	__u8 devfn;
	__u32 domain;
	__u32 approved;
	__u32 reserved;
};

struct irrevia_integrity_report_v1 {
	__u32 version;		/* Input, report version for the ioctl. */
	__u32 flags;		/* Zero on input, IRREVIA_REPORT_* on output. */
	__aligned_u64 capture_boottime_ns;
	__aligned_u64 captured_until_boottime_ns;
	__aligned_u64 policy_generation;
	__aligned_u64 kernel_taint;
	__u32 secure_boot;
	__u32 verified_host_root;
	__u32 tpm2;
	__u32 measured_boot_log;
	__u32 guest;
	__u32 lockdown;
	__u32 boot_integrity;
	__u32 module_signatures;
	__u32 kexec_policy;
	__u32 iommu_default_translation;
	__u32 ptrace_observed;
	__u32 enrolled;
	__u32 mdwe;
	__u32 deny_execstack_execmod_execheap;
	__u32 process_count;
	__u32 module_count;
	__u32 iommu_registered;
	__u32 interrupt_remapping;
	__u32 vfio_unsafe_noiommu;
	__u32 dma_paging_groups;
	__u32 dma_identity_groups;
	__u32 dma_blocked_groups;
	__u32 dma_unknown_groups;
	__u32 dma_assignment_count;
	__u8 release[IRREVIA_INTEGRITY_RELEASE_LEN];
	__u8 build_id[IRREVIA_INTEGRITY_BUILD_ID_LEN];
	__u8 caller_image_sha384[IRREVIA_INTEGRITY_IMAGE_ID_LEN];
	__u8 reserved[3];
	struct irrevia_integrity_process_v1 processes[IRREVIA_INTEGRITY_MAX_PROCESSES];
	struct irrevia_integrity_module_v1 modules[IRREVIA_INTEGRITY_MAX_MODULES];
	struct irrevia_integrity_assignment_v1 dma_assignments[IRREVIA_INTEGRITY_MAX_ASSIGNMENTS];
};

#define IRREVIA_INTEGRITY_REPORT _IOWR(0xe6, 9, struct irrevia_integrity_report_v1)

struct irrevia_integrity_report_v2 {
	struct irrevia_integrity_report_v1 v1;
	__u32 ipe_enforcing;
	__u32 ipe_policy_locked;
	__u32 enrollment_perf_gate;
	__u32 livepatch_active;
	__u32 reserved[4];
};

#define IRREVIA_INTEGRITY_REPORT_V2 _IOWR(0xe6, 9, struct irrevia_integrity_report_v2)

struct irrevia_integrity_enroll_v1 {
	__u32 version;
	__u32 flags;
};

struct irrevia_broker_enrollment {
	__aligned_u64 id;
	__aligned_u64 policy_generation;
	__aligned_u64 instance;
	__s32 pid;
	__u32 uid;
	__u8 image_sha384[IRREVIA_INTEGRITY_IMAGE_ID_LEN];
};

struct irrevia_broker_enrollment_verdict {
	__aligned_u64 id;
	__aligned_u64 policy_generation;
	__u32 allow;
	__u32 reserved;
};

#define IRREVIA_INTEGRITY_ENROLL _IOW(0xe6, 10, struct irrevia_integrity_enroll_v1)
#define IRREVIA_BROKER_NEXT_ENROLLMENT _IOR(0xe6, 11, struct irrevia_broker_enrollment)
#define IRREVIA_BROKER_ENROLLMENT_VERDICT _IOW(0xe6, 12, struct irrevia_broker_enrollment_verdict)

#endif /* _UAPI_LINUX_IRREVIA_H */
