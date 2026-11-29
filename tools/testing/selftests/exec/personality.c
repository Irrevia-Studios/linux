// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <sys/personality.h>

#include "../kselftest_harness.h"

static const unsigned int unsafe_flags[] = {
	READ_IMPLIES_EXEC,
	ADDR_NO_RANDOMIZE,
	ADDR_COMPAT_LAYOUT,
	MMAP_PAGE_ZERO,
};

TEST(reject_unsafe_personality)
{
	const int original = personality(0xffffffffUL);
	size_t i;

	ASSERT_GE(original, 0);
	for (i = 0; i < ARRAY_SIZE(unsafe_flags); i++) {
		int ret = personality(PER_LINUX | UNAME26 | unsafe_flags[i]);
		int error = errno;

		EXPECT_EQ(ret, -1);
		EXPECT_EQ(error, EINVAL);
		EXPECT_EQ(personality(0xffffffffUL), original);
	}
}

TEST(allow_safe_personality)
{
	const int original = personality(0xffffffffUL);
	unsigned int updated;
	size_t i;

	ASSERT_GE(original, 0);
	updated = original ^ UNAME26;
	for (i = 0; i < ARRAY_SIZE(unsafe_flags); i++)
		updated &= ~unsafe_flags[i];

	ASSERT_EQ(personality(updated), original);
	EXPECT_EQ(personality(0xffffffffUL), updated);
}

TEST_HARNESS_MAIN
