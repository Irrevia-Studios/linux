// SPDX-License-Identifier: GPL-2.0

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../kselftest_harness.h"

static unsigned char elf_bss[3 * 65536];

TEST(execstack_elf)
{
	char *const argv[] = { "./execstack-elf", NULL };
	char *const envp[] = { NULL };

	ASSERT_EQ(access(argv[0], X_OK), 0);
	ASSERT_EQ(execve(argv[0], argv, envp), -1);
	EXPECT_EQ(errno, EACCES);
}

TEST(initial_stack)
{
	size_t len = getpagesize();
	char on_stack;
	void *page = (void *)((uintptr_t)&on_stack & ~(len - 1));

	ASSERT_EQ(mprotect(page, len, PROT_READ | PROT_WRITE | PROT_EXEC), -1);
	EXPECT_EQ(errno, EACCES);
}

TEST(stack_mappings)
{
	const int flags[] = { MAP_STACK, MAP_GROWSDOWN };
	const size_t len = getpagesize();
	size_t i;

	for (i = 0; i < ARRAY_SIZE(flags); i++) {
		int map_flags = MAP_PRIVATE | MAP_ANONYMOUS | flags[i];
		void *area;

		area = mmap(NULL, len, PROT_READ | PROT_EXEC, map_flags, -1, 0);
		ASSERT_EQ(area, MAP_FAILED);
		EXPECT_EQ(errno, EACCES);

		area = mmap(NULL, len, PROT_READ | PROT_WRITE, map_flags, -1, 0);
		ASSERT_NE(area, MAP_FAILED);
		EXPECT_EQ(mprotect(area, len, PROT_READ | PROT_EXEC), -1);
		EXPECT_EQ(errno, EACCES);
		ASSERT_EQ(munmap(area, len), 0);
	}
}

TEST(private_file_execmod)
{
	const size_t len = getpagesize();
	void *area;
	int fd;

	fd = open("/proc/self/exe", O_RDONLY);
	ASSERT_GE(fd, 0);

	area = mmap(NULL, len, PROT_READ | PROT_WRITE | PROT_EXEC,
		    MAP_PRIVATE, fd, 0);
	ASSERT_EQ(area, MAP_FAILED);
	EXPECT_EQ(errno, EACCES);

	area = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
	ASSERT_NE(area, MAP_FAILED);
	ASSERT_EQ(close(fd), 0);

	ASSERT_EQ(mprotect(area, len, PROT_READ | PROT_EXEC), 0);
	EXPECT_EQ(mprotect(area, len, PROT_READ | PROT_WRITE | PROT_EXEC), -1);
	EXPECT_EQ(errno, EACCES);

	ASSERT_EQ(mprotect(area, len, PROT_READ | PROT_WRITE), 0);
	*(char *)area = 0;
	ASSERT_EQ(mprotect(area, len, PROT_READ), 0);
	EXPECT_EQ(mprotect(area, len, PROT_READ | PROT_EXEC), -1);
	EXPECT_EQ(errno, EACCES);
	EXPECT_EQ(munmap(area, len), 0);
}

TEST(anonymous_execmem)
{
	const size_t len = getpagesize();
	void *area;

	area = mmap(NULL, len, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(area, MAP_FAILED);
	*(char *)area = 'x';
	EXPECT_EQ(mprotect(area, len, PROT_READ | PROT_EXEC), 0);
	EXPECT_EQ(*(char *)area, 'x');
	EXPECT_EQ(munmap(area, len), 0);
}

TEST(anonymous_elf_data)
{
	const size_t len = getpagesize();
	uintptr_t start = (uintptr_t)elf_bss;
	unsigned char *page;

	if (len > sizeof(elf_bss) / 3)
		SKIP(return, "page size exceeds the ELF BSS fixture");
	/* Select a whole zero-fill page beyond the segment's file-backed tail. */
	page = (void *)(((start + len - 1) & ~(len - 1)) + len);
	ASSERT_EQ(*page, 0);
	*page = 'x';
	ASSERT_EQ(mprotect(page, len, PROT_READ | PROT_EXEC), -1);
	EXPECT_EQ(errno, EACCES);
	EXPECT_EQ(*page, 'x');
}

TEST_HARNESS_MAIN
