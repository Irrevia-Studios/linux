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
	IRREVIA_PERMISSION_KVM = 6,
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

struct irrevia_broker_native_event {
	__s32 pidfd;
	__u32 permission;
	__aligned_u64 instance;
	__aligned_u64 policy_generation;
	__aligned_u64 grant_generation;
};

#define IRREVIA_BROKER_CLEAR_ACCOUNT _IOW(0xe6, 14, __u32)
#define IRREVIA_BROKER_NEXT_NATIVE _IOR(0xe6, 15, struct irrevia_broker_native_event)
#define IRREVIA_BROKER_PROFILE_SERVER (1U << 0)
#define IRREVIA_BROKER_SET_PROFILE _IOW(0xe6, 16, __u32)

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

#define IRREVIA_FILE_HANDLE_BYTES 128

struct irrevia_broker_file_key {
	__s32 targetfd;
	__u32 type;
	__u32 length;
	__u32 reserved;
	__u8 uuid[16];
	__u8 handle[IRREVIA_FILE_HANDLE_BYTES];
};

struct irrevia_broker_home {
	__s32 rootfd;
	__u32 owner_uid;
	__u32 flags;
	__u32 reserved;
	__u8 owner_key[IRREVIA_STORAGE_KEY_LEN];
};

#define IRREVIA_BROKER_FILE_KEY _IOWR(0xe6, 17, struct irrevia_broker_file_key)
#define IRREVIA_BROKER_MANAGE_HOME _IOW(0xe6, 18, struct irrevia_broker_home)

struct irrevia_broker_wx {
	__u8 image_sha384[48];
};

#define IRREVIA_BROKER_ADD_WX _IOW(0xe6, 19, struct irrevia_broker_wx)
#define IRREVIA_BROKER_DENY_NATIVE _IOW(0xe6, 20, struct irrevia_broker_grant)

#define IRREVIA_INTEGRITY_VERSION	1
#define IRREVIA_INTEGRITY_VERSION_2	2
#define IRREVIA_INTEGRITY_VERSION_3	3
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
#define IRREVIA_REPORT_UNCONFINED_DMA		(1U << 5)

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

enum irrevia_integrity_hsti_status {
	IRREVIA_HSTI_UNSUPPORTED,
	IRREVIA_HSTI_FAILED,
	IRREVIA_HSTI_PASSED,
};

struct irrevia_integrity_report_v3 {
	struct irrevia_integrity_report_v2 v2;
	__u32 firmware_dma_opt_in;	/* enum irrevia_integrity_state */
	__u32 hsti_status;		/* enum irrevia_integrity_hsti_status */
	__u32 reserved[2];
};

#define IRREVIA_INTEGRITY_REPORT_V3 _IOWR(0xe6, 9, struct irrevia_integrity_report_v3)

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

#define IRREVIA_INVENTORY_VERSION		1
#define IRREVIA_INVENTORY_MAX_PROCESSES		128
#define IRREVIA_INVENTORY_MAX_USB_DEVICES	64
#define IRREVIA_INVENTORY_MAX_INPUT_DEVICES	64
#define IRREVIA_INVENTORY_COMM_LEN		16
#define IRREVIA_INVENTORY_MAX_FIREWIRE_CARDS	16
#define IRREVIA_INVENTORY_MAX_FIREWIRE_NODES	64
#define IRREVIA_INVENTORY_MAX_THUNDERBOLT_DOMAINS	16

#define IRREVIA_INVENTORY_PROCESSES_TRUNCATED	(1U << 0)
#define IRREVIA_INVENTORY_PROCESSES_INCOMPLETE	(1U << 1)
#define IRREVIA_INVENTORY_USB_TRUNCATED		(1U << 2)
#define IRREVIA_INVENTORY_USB_INCOMPLETE		(1U << 3)
#define IRREVIA_INVENTORY_INPUT_TRUNCATED	(1U << 4)
#define IRREVIA_INVENTORY_STALE			(1U << 5)
#define IRREVIA_INVENTORY_FIREWIRE_TRUNCATED	(1U << 6)
#define IRREVIA_INVENTORY_FIREWIRE_INCOMPLETE	(1U << 7)
#define IRREVIA_INVENTORY_THUNDERBOLT_TRUNCATED	(1U << 8)
#define IRREVIA_INVENTORY_THUNDERBOLT_INCOMPLETE	(1U << 9)
#define IRREVIA_INVENTORY_EXTERNAL_DMA_INCOMPLETE (1U << 10)
#define IRREVIA_INVENTORY_UNCONFINED_DMA		(1U << 11)

#define IRREVIA_INVENTORY_IMAGE_KNOWN		(1U << 0)

struct irrevia_inventory_process_v1 {
	__s32 pid;	/* Thread-group ID in the caller's PID namespace. */
	__u32 flags;	/* IRREVIA_INVENTORY_IMAGE_KNOWN. */
	char comm[IRREVIA_INVENTORY_COMM_LEN];
	__u8 image_sha384[IRREVIA_INTEGRITY_IMAGE_ID_LEN];
};

struct irrevia_inventory_usb_v1 {
	__u16 vendor;
	__u16 product;
	__u16 device_version;
	__u16 bus;
	__u8 address;
	__u8 device_class;
	__u8 device_subclass;
	__u8 device_protocol;
	__u32 reserved;
};

struct irrevia_inventory_input_v1 {
	__u16 bus;	/* BUS_* from linux/input.h. */
	__u16 vendor;
	__u16 product;
	__u16 device_version;
	__u32 event_types;	/* Supported EV_* types, one bit per type. */
	__u32 reserved;
};

struct irrevia_inventory_firewire_card_v1 {
	__u32 card;
	__u32 unfiltered_dma;	/* enum irrevia_integrity_state */
};

#define IRREVIA_FIREWIRE_VENDOR_KNOWN	(1U << 0)
#define IRREVIA_FIREWIRE_MODEL_KNOWN	(1U << 1)

struct irrevia_inventory_firewire_node_v1 {
	__u32 card;
	__u16 node_id;
	__u16 flags;	/* IRREVIA_FIREWIRE_* */
	__u32 vendor;
	__u32 model;
};

enum irrevia_thunderbolt_security {
	IRREVIA_THUNDERBOLT_SECURITY_UNKNOWN,
	IRREVIA_THUNDERBOLT_SECURITY_NONE,
	IRREVIA_THUNDERBOLT_SECURITY_USER,
	IRREVIA_THUNDERBOLT_SECURITY_SECURE,
	IRREVIA_THUNDERBOLT_SECURITY_DPONLY,
	IRREVIA_THUNDERBOLT_SECURITY_USBONLY,
	IRREVIA_THUNDERBOLT_SECURITY_NOPCIE,
};

enum irrevia_thunderbolt_connection_manager {
	IRREVIA_THUNDERBOLT_CM_UNKNOWN,
	IRREVIA_THUNDERBOLT_CM_FIRMWARE,
	IRREVIA_THUNDERBOLT_CM_KERNEL,
};

struct irrevia_inventory_thunderbolt_v1 {
	__u32 domain;
	__u32 security_level;		/* enum irrevia_thunderbolt_security */
	__u32 connection_manager;	/* enum irrevia_thunderbolt_connection_manager */
	__u32 iommu_dma_protection;	/* Thunderbolt driver's domain-level indicator. */
	__u32 firmware_preboot_dma;	/* Firmware indication, when available. */
	__u32 reserved;
};

struct irrevia_integrity_inventory_v1 {
	__u32 version;		/* Input, IRREVIA_INVENTORY_VERSION. */
	__u32 flags;		/* Zero on input, IRREVIA_INVENTORY_* on output. */
	__aligned_u64 capture_boottime_ns;
	__aligned_u64 captured_until_boottime_ns;
	__aligned_u64 policy_generation;
	__u32 process_count;
	__u32 usb_count;
	__u32 input_count;
	__u32 usb_state;		/* enum irrevia_integrity_state */
	__u32 input_state;	/* enum irrevia_integrity_state */
	__u32 firewire_card_count;
	__u32 firewire_node_count;
	__u32 firewire_state;
	__u32 thunderbolt_count;
	__u32 thunderbolt_state;
	__u32 external_dma_state;
	__u32 external_dma_paging;
	__u32 external_dma_identity;
	__u32 external_dma_blocked;
	__u32 external_dma_unknown;
	__u32 reserved[3];
	struct irrevia_inventory_process_v1 processes[IRREVIA_INVENTORY_MAX_PROCESSES];
	struct irrevia_inventory_usb_v1 usb_devices[IRREVIA_INVENTORY_MAX_USB_DEVICES];
	struct irrevia_inventory_input_v1 input_devices[IRREVIA_INVENTORY_MAX_INPUT_DEVICES];
	struct irrevia_inventory_firewire_card_v1
		firewire_cards[IRREVIA_INVENTORY_MAX_FIREWIRE_CARDS];
	struct irrevia_inventory_firewire_node_v1
		firewire_nodes[IRREVIA_INVENTORY_MAX_FIREWIRE_NODES];
	struct irrevia_inventory_thunderbolt_v1
		thunderbolt_domains[IRREVIA_INVENTORY_MAX_THUNDERBOLT_DOMAINS];
};

#define IRREVIA_INTEGRITY_INVENTORY _IOWR(0xe6, 13, struct irrevia_integrity_inventory_v1)

#endif /* _UAPI_LINUX_IRREVIA_H */
