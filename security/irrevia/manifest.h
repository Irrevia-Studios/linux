/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2026 Irrevia Studios */
#ifndef _SECURITY_IRREVIA_MANIFEST_H
#define _SECURITY_IRREVIA_MANIFEST_H

#include <crypto/sha2.h>

enum irrevia_exec_purpose {
	IRREVIA_EXEC_APP = 1,
	IRREVIA_EXEC_SYSTEM,
	IRREVIA_EXEC_HELPER,
	IRREVIA_EXEC_INIT,
	IRREVIA_EXEC_BROKER,
	IRREVIA_EXEC_CODE,
	IRREVIA_EXEC_MODULE,
};

#define IRREVIA_EXEC_PURPOSE_MASK	0x3f
#define IRREVIA_EXEC_HOST_DATA_READER	0x40
#define IRREVIA_EXEC_BPF_LOADER		0x80

/* Each field is a byte array or a single byte in the signed format. */
struct irrevia_manifest_key {
	u8 path[SHA384_DIGEST_SIZE];
	u8 image[SHA384_DIGEST_SIZE];
};

struct irrevia_manifest_entry {
	struct irrevia_manifest_key key;
	u8 principal[SHA256_DIGEST_SIZE];
	u8 purpose;
	u8 path_offset[sizeof(__le32)];
	u8 path_len[sizeof(__le16)];
};

static inline enum irrevia_exec_purpose
irrevia_manifest_purpose(const struct irrevia_manifest_entry *entry)
{
	return entry ? entry->purpose & IRREVIA_EXEC_PURPOSE_MASK : 0;
}

extern const u8 irrevia_exec_manifest[], irrevia_exec_manifest_end[];
extern const u8 irrevia_exec_manifest_signature[];
extern const u8 irrevia_exec_manifest_signature_end[];

int irrevia_manifest_init(void);
const struct irrevia_manifest_entry *irrevia_manifest_find(const char *path,
							  const u8 *digest);
const char *irrevia_manifest_path(const struct irrevia_manifest_entry *entry);

#endif
