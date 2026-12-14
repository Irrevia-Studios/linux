/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_IRREVIA_EXEC_H
#define _LINUX_IRREVIA_EXEC_H

#include <linux/types.h>

struct file;
struct irrevia_manifest_entry;

#ifdef CONFIG_SECURITY_IRREVIA_APP_PERMISSIONS
const struct irrevia_manifest_entry *
irrevia_exec_manifest_lookup(struct file *file, const u8 *digest);
int irrevia_exec_manifest_hash(struct file *file, u8 *digest);
bool irrevia_exec_manifest_module(const struct irrevia_manifest_entry *entry);
#endif

#endif /* _LINUX_IRREVIA_EXEC_H */
