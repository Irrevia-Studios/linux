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

#endif /* _UAPI_LINUX_IRREVIA_H */
