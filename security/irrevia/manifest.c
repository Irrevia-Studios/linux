// SPDX-License-Identifier: GPL-2.0
// Copyright (C) 2026 Irrevia Studios

#include <linux/cache.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/limits.h>
#include <linux/overflow.h>
#include <linux/sizes.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/verification.h>

#include "manifest.h"

#define IRREVIA_MANIFEST_MAX_SIZE SZ_1M

static const char manifest_magic[] = "IRREVIA-EXEC-1\n";
#define IRREVIA_MANIFEST_HEADER_LEN (sizeof(manifest_magic) - 1 + sizeof(__le32))

static const struct irrevia_manifest_entry *const manifest_entries =
	(const void *)(irrevia_exec_manifest + IRREVIA_MANIFEST_HEADER_LEN);
static const char *manifest_paths __ro_after_init;
static size_t manifest_count __ro_after_init;

int __init irrevia_manifest_init(void)
{
	const size_t magic_len = sizeof(manifest_magic) - 1;
	const size_t header_len = IRREVIA_MANIFEST_HEADER_LEN;
	const size_t len = irrevia_exec_manifest_end - irrevia_exec_manifest;
	const size_t sig_len = irrevia_exec_manifest_signature_end -
			       irrevia_exec_manifest_signature;
	const struct irrevia_manifest_entry *entries = manifest_entries;
	const char *paths;
	size_t count, i, path_bytes, used = 0;
	int ret;

	if (len <= header_len || len > IRREVIA_MANIFEST_MAX_SIZE ||
	    !sig_len || sig_len > IRREVIA_MANIFEST_MAX_SIZE ||
	    memcmp(irrevia_exec_manifest, manifest_magic, magic_len))
		return -EBADMSG;

	ret = verify_pkcs7_build_manifest_signature(irrevia_exec_manifest, len,
						    irrevia_exec_manifest_signature,
						    sig_len);
	if (ret)
		return ret;

	count = get_unaligned_le32(irrevia_exec_manifest + magic_len);
	if (!count || count > (len - header_len) / sizeof(*entries))
		return -EBADMSG;
	paths = (const void *)(entries + count);
	path_bytes = len - header_len - count * sizeof(*entries);
	for (i = 0; i < count; i++) {
		const struct irrevia_manifest_entry *entry = &entries[i];
		enum irrevia_exec_purpose purpose = irrevia_manifest_purpose(entry);
		size_t path_len = get_unaligned_le16(entry->path_len);
		size_t end;
		u8 digest[SHA384_DIGEST_SIZE];

		if (purpose < IRREVIA_EXEC_APP || purpose > IRREVIA_EXEC_MODULE ||
		    !memchr_inv(entry->principal, 0, sizeof(entry->principal)))
			return -EBADMSG;
		if (entry->purpose != purpose && purpose != IRREVIA_EXEC_INIT &&
		    purpose != IRREVIA_EXEC_SYSTEM && purpose != IRREVIA_EXEC_HELPER &&
		    purpose != IRREVIA_EXEC_BROKER)
			return -EBADMSG;
		if (i && memcmp(&entries[i - 1].key, &entry->key,
				 sizeof(entry->key)) >= 0)
			return -EBADMSG;
		if (get_unaligned_le32(entry->path_offset) != used ||
		    !path_len || path_len >= PATH_MAX ||
		    check_add_overflow(used, path_len + 1, &end) || end > path_bytes ||
		    paths[used] != '/' || paths[end - 1] ||
		    memchr(paths + used, 0, path_len))
			return -EBADMSG;
		sha384(paths + used, path_len, digest);
		if (memcmp(digest, entry->key.path, sizeof(digest)))
			return -EBADMSG;
		used = end;
	}
	if (used != path_bytes)
		return -EBADMSG;

	manifest_paths = paths;
	manifest_count = count;
	return 0;
}

const char *irrevia_manifest_path(const struct irrevia_manifest_entry *entry)
{
	return manifest_paths + get_unaligned_le32(entry->path_offset);
}

const struct irrevia_manifest_entry *irrevia_manifest_find(const char *path,
							  const u8 *digest)
{
	struct irrevia_manifest_key key;
	size_t low = 0, high = manifest_count;

	sha384(path, strlen(path), key.path);
	if (digest)
		memcpy(key.image, digest, sizeof(key.image));
	while (low < high) {
		size_t mid = low + (high - low) / 2;
		const struct irrevia_manifest_entry *entry = &manifest_entries[mid];
		int order = memcmp(&key, &entry->key,
				   digest ? sizeof(key) : sizeof(key.path));

		if (!order)
			return strcmp(path, irrevia_manifest_path(entry)) ? NULL : entry;
		if (order < 0)
			high = mid;
		else
			low = mid + 1;
	}

	return NULL;
}
