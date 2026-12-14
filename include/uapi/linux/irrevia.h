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

#endif /* _UAPI_LINUX_IRREVIA_H */
