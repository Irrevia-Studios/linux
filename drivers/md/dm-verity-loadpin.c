// SPDX-License-Identifier: GPL-2.0-only

#include <linux/list.h>
#include <linux/kernel.h>
#include <linux/blkdev.h>
#include <linux/dm-verity-loadpin.h>
#include <linux/hex.h>

#include "dm.h"
#include "dm-core.h"
#include "dm-verity.h"

#define DM_MSG_PREFIX	"verity-loadpin"

#ifdef CONFIG_SECURITY_LOADPIN_VERITY_BUILTIN
static const char loadpin_verity_roots[] = CONFIG_SECURITY_LOADPIN_VERITY_BUILTIN_ROOTS;

static bool verity_hex_matches(const char *hex, size_t len, const u8 *bytes,
			       unsigned int count)
{
	unsigned int i;

	if (len % 2 || len / 2 != count)
		return false;
	for (i = 0; i < count; i++) {
		int high = hex_to_bin(hex[2 * i]);
		int low = hex_to_bin(hex[2 * i + 1]);

		if (high < 0 || low < 0 || (high << 4 | low) != bytes[i])
			return false;
	}
	return true;
}

static bool loadpin_verity_root_matches(const struct dm_verity *v)
{
	char prefix[CRYPTO_MAX_ALG_NAME + 64];
	const char *entry = loadpin_verity_roots;
	size_t len, prefix_len;

	prefix_len = snprintf(prefix, sizeof(prefix), "%s:%u:%u:%u:%llu:",
			      v->alg_name, v->version, 1U << v->data_dev_block_bits,
			      1U << v->hash_dev_block_bits,
			      (unsigned long long)v->data_blocks);
	if (prefix_len >= sizeof(prefix))
		return false;

	for (;; entry += len) {
		const char *digest, *sep, *salt;
		size_t salt_len;

		entry += strspn(entry, " ");
		len = strcspn(entry, " ");
		if (!len)
			return false;
		if (len <= prefix_len || memcmp(entry, prefix, prefix_len))
			continue;

		digest = entry + prefix_len;
		sep = strnchr(digest, len - prefix_len, ':');
		if (!sep || !verity_hex_matches(digest, sep - digest, v->root_digest,
					       v->digest_size))
			continue;
		salt = sep + 1;
		salt_len = entry + len - salt;
		if (v->salt_size ? verity_hex_matches(salt, salt_len, v->salt, v->salt_size) :
		    (salt_len == 1 && *salt == '-'))
			return true;
	}
}
#else
LIST_HEAD(dm_verity_loadpin_trusted_root_digests);
#endif

static bool is_trusted_verity_target(struct dm_target *ti)
{
	int verity_mode;
#ifdef CONFIG_SECURITY_LOADPIN_VERITY_BUILTIN
	const struct dm_verity *v = ti->private;
#else
	u8 *root_digest;
	unsigned int digest_size;
	struct dm_verity_loadpin_trusted_root_digest *trd;
	bool trusted = false;
#endif

	if (!dm_is_verity_target(ti))
		return false;

	verity_mode = dm_verity_get_mode(ti);

	if ((verity_mode != DM_VERITY_MODE_EIO) &&
	    (verity_mode != DM_VERITY_MODE_RESTART) &&
	    (verity_mode != DM_VERITY_MODE_PANIC))
		return false;

#ifdef CONFIG_SECURITY_LOADPIN_VERITY_BUILTIN
	return !v->validated_blocks &&
	       ti->len == v->data_blocks << (v->data_dev_block_bits - SECTOR_SHIFT) &&
	       loadpin_verity_root_matches(v);
#else
	if (dm_verity_get_root_digest(ti, &root_digest, &digest_size))
		return false;

	list_for_each_entry(trd, &dm_verity_loadpin_trusted_root_digests, node) {
		if ((trd->len == digest_size) &&
		    !memcmp(trd->data, root_digest, digest_size)) {
			trusted = true;
			break;
		}
	}

	kfree(root_digest);

	return trusted;
#endif
}

/*
 * Determines whether the file system of a superblock is located on
 * a verity device that is trusted by LoadPin.
 */
bool dm_verity_loadpin_is_bdev_trusted(struct block_device *bdev)
{
	struct mapped_device *md;
	struct dm_table *table;
	struct dm_target *ti;
	int srcu_idx;
	bool trusted = false;

	if (bdev == NULL)
		return false;

#ifdef CONFIG_SECURITY_LOADPIN_VERITY_BUILTIN
	if (!loadpin_verity_roots[0] || bdev_is_partition(bdev))
		return false;
#else
	if (list_empty(&dm_verity_loadpin_trusted_root_digests))
		return false;
#endif

	md = dm_get_md(bdev->bd_dev);
	if (!md)
		return false;

	table = dm_get_live_table(md, &srcu_idx);

	if (!table || table->num_targets != 1)
		goto out;

	ti = dm_table_get_target(table, 0);
	if (IS_ENABLED(CONFIG_SECURITY_LOADPIN_VERITY_BUILTIN) &&
	    (ti->begin || ti->len != bdev_nr_sectors(bdev)))
		goto out;

	if (is_trusted_verity_target(ti))
		trusted = true;

out:
	dm_put_live_table(md, srcu_idx);
	dm_put(md);

	return trusted;
}
