/* SPDX-License-Identifier: GPL-2.0 */
/* Perform sanity checking for object sizes for uaccess.h and uio.h. */
#ifndef __LINUX_UCOPYSIZE_H__
#define __LINUX_UCOPYSIZE_H__

#include <linux/bug.h>
#include <linux/jump_label.h>

#ifdef CONFIG_MMU
DECLARE_STATIC_KEY_FALSE(vmalloc_nousercopy_in_use);
bool __check_vmalloc_usercopy(const void *ptr, unsigned long n, bool to_user);

static __always_inline bool check_vmalloc_usercopy(const void *ptr,
						 unsigned long n, bool to_user)
{
	if (static_branch_unlikely(&vmalloc_nousercopy_in_use))
		return __check_vmalloc_usercopy(ptr, n, to_user);
	return true;
}
#else
static __always_inline bool check_vmalloc_usercopy(const void *ptr,
						 unsigned long n, bool to_user)
{
	return true;
}
#endif

#ifdef CONFIG_HARDENED_USERCOPY
extern void __check_object_size(const void *ptr, unsigned long n,
					bool to_user);

DECLARE_STATIC_KEY_MAYBE(CONFIG_HARDENED_USERCOPY_DEFAULT_ON,
			   validate_usercopy_range);

static __always_inline void check_object_size(const void *ptr, unsigned long n,
					      bool to_user)
{
	if ((!__builtin_constant_p(n) || IS_ENABLED(CONFIG_SLAB_KMALLOC_BOUNDS) ||
	     IS_ENABLED(CONFIG_SLAB_CANARIES)) &&
	    static_branch_maybe(CONFIG_HARDENED_USERCOPY_DEFAULT_ON,
				&validate_usercopy_range)) {
		__check_object_size(ptr, n, to_user);
	}
}
#else
static inline void check_object_size(const void *ptr, unsigned long n,
				     bool to_user)
{ }
#endif /* CONFIG_HARDENED_USERCOPY */

static __always_inline void check_object_size_after_usercopy(const void *ptr,
							    unsigned long written)
{
	if (IS_ENABLED(CONFIG_SLAB_CANARIES) && written)
		check_object_size(ptr, written, false);
}

extern void __compiletime_error("copy source size is too small")
__bad_copy_from(void);
extern void __compiletime_error("copy destination size is too small")
__bad_copy_to(void);

void __copy_overflow(int size, unsigned long count);

static inline void copy_overflow(int size, unsigned long count)
{
	if (IS_ENABLED(CONFIG_BUG))
		__copy_overflow(size, count);
}

static __always_inline __must_check bool
check_copy_size(const void *addr, size_t bytes, bool is_source)
{
	int sz = __builtin_object_size(addr, 0);
	if (unlikely(sz >= 0 && sz < bytes)) {
		if (!__builtin_constant_p(bytes))
			copy_overflow(sz, bytes);
		else if (is_source)
			__bad_copy_from();
		else
			__bad_copy_to();
		return false;
	}
	if (WARN_ON_ONCE(bytes > INT_MAX))
		return false;
	if (!check_vmalloc_usercopy(addr, bytes, is_source))
		return false;
	check_object_size(addr, bytes, is_source);
	return true;
}

#endif /* __LINUX_UCOPYSIZE_H__ */
