/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_IRREVIA_ROOT_H
#define _LINUX_IRREVIA_ROOT_H

#include <linux/fs_struct.h>
#include <linux/types.h>

struct file;
struct fs_struct;
struct path;
struct super_block;
struct vfsmount;

#ifdef CONFIG_SECURITY_IRREVIA_VERIFIED_ROOT
extern const u8 irrevia_root_ticket_certificate[], irrevia_root_ticket_certificate_end[];

void irrevia_root_capture_initramfs(const struct path *root);
void irrevia_root_record_bdev(struct super_block *sb);
int irrevia_root_mount_begin(const struct vfsmount *mnt);
void irrevia_root_mount_end(struct vfsmount *mnt, bool success);
int irrevia_root_chroot(struct fs_struct *fs, const struct path *path);
int irrevia_root_pivot_begin(const struct path *old, const struct path *new);
void irrevia_root_pivot_end(void);
bool irrevia_root_exec_allowed(const struct file *file, bool pid1);
void irrevia_root_enrollment_hash(const void *data, size_t len);
void irrevia_root_enrollment_status(bool dbx_read, bool mokx_read);
#else
static inline void irrevia_root_capture_initramfs(const struct path *root)
{
}
static inline void irrevia_root_record_bdev(struct super_block *sb)
{
}
static inline int irrevia_root_mount_begin(const struct vfsmount *mnt)
{
	return 0;
}
static inline void irrevia_root_mount_end(struct vfsmount *mnt, bool success)
{
}
static inline int irrevia_root_chroot(struct fs_struct *fs, const struct path *path)
{
	set_fs_root(fs, path);
	return 0;
}
static inline int irrevia_root_pivot_begin(const struct path *old, const struct path *new)
{
	return 0;
}
static inline void irrevia_root_pivot_end(void)
{
}
static inline bool irrevia_root_exec_allowed(const struct file *file, bool pid1)
{
	return true;
}
static inline void irrevia_root_enrollment_hash(const void *data, size_t len)
{
}
static inline void irrevia_root_enrollment_status(bool dbx_read, bool mokx_read)
{
}
#endif

#endif /* _LINUX_IRREVIA_ROOT_H */
