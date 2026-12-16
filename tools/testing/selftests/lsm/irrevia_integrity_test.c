// SPDX-License-Identifier: GPL-2.0

#include <fcntl.h>
#include <linux/irrevia.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kselftest_harness.h"

TEST(irrevia_integrity_abi)
{
	EXPECT_EQ(3344, sizeof(struct irrevia_integrity_report_v1));
	EXPECT_EQ(3344, _IOC_SIZE(IRREVIA_INTEGRITY_REPORT));
	EXPECT_EQ(272, offsetof(struct irrevia_integrity_report_v1, processes));
	EXPECT_EQ(3088, offsetof(struct irrevia_integrity_report_v1, dma_assignments));
	EXPECT_EQ(3376, sizeof(struct irrevia_integrity_report_v2));
	EXPECT_EQ(3376, _IOC_SIZE(IRREVIA_INTEGRITY_REPORT_V2));
	EXPECT_EQ(3344, offsetof(struct irrevia_integrity_report_v2, ipe_enforcing));
	EXPECT_EQ(3392, sizeof(struct irrevia_integrity_report_v3));
	EXPECT_EQ(3392, _IOC_SIZE(IRREVIA_INTEGRITY_REPORT_V3));
	EXPECT_EQ(3376, offsetof(struct irrevia_integrity_report_v3, firmware_dma_opt_in));
	EXPECT_EQ(3380, offsetof(struct irrevia_integrity_report_v3, hsti_status));
	EXPECT_EQ(8, _IOC_SIZE(IRREVIA_INTEGRITY_ENROLL));
	EXPECT_EQ(80, _IOC_SIZE(IRREVIA_BROKER_NEXT_ENROLLMENT));
	EXPECT_EQ(24, _IOC_SIZE(IRREVIA_BROKER_ENROLLMENT_VERDICT));
	EXPECT_EQ(12904, sizeof(struct irrevia_integrity_inventory_v1));
	EXPECT_EQ(12904, _IOC_SIZE(IRREVIA_INTEGRITY_INVENTORY));
	EXPECT_EQ(104, offsetof(struct irrevia_integrity_inventory_v1, processes));
	EXPECT_EQ(9320, offsetof(struct irrevia_integrity_inventory_v1, usb_devices));
	EXPECT_EQ(10344, offsetof(struct irrevia_integrity_inventory_v1, input_devices));
	EXPECT_EQ(12520, offsetof(struct irrevia_integrity_inventory_v1, thunderbolt_domains));
}

TEST(irrevia_integrity_descriptor)
{
	struct irrevia_integrity_report_v1 report = {
		.version = IRREVIA_INTEGRITY_VERSION,
	};
	int fd, status;
	void *mapping;
	pid_t child;
	char byte;

	fd = open("/dev/irrevia-integrity", O_RDONLY);
	if (fd < 0 && errno == ENOENT)
		SKIP(return, "Process integrity device unavailable");
	ASSERT_GE(fd, 0);

	EXPECT_EQ(-1, ioctl(fd, 0, &report));
	EXPECT_EQ(ENOTTY, errno);
	EXPECT_EQ(-1, read(fd, &byte, sizeof(byte)));
	EXPECT_EQ(EINVAL, errno);
	mapping = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	EXPECT_EQ(MAP_FAILED, mapping);
	if (mapping != MAP_FAILED)
		munmap(mapping, 4096);

	child = fork();
	ASSERT_GE(child, 0);
	if (!child) {
		struct irrevia_integrity_report_v2 extended = {
			.v1.version = IRREVIA_INTEGRITY_VERSION_2,
		};
		struct irrevia_integrity_report_v3 platform = {
			.v2.v1.version = IRREVIA_INTEGRITY_VERSION_3,
		};
		struct irrevia_integrity_inventory_v1 inventory = {
			.version = IRREVIA_INVENTORY_VERSION,
		};

		if (ioctl(fd, IRREVIA_INTEGRITY_REPORT, &report) != -1 || errno != EACCES)
			_exit(1);
		if (ioctl(fd, IRREVIA_INTEGRITY_REPORT_V2, &extended) != -1 || errno != EACCES)
			_exit(1);
		if (ioctl(fd, IRREVIA_INTEGRITY_REPORT_V3, &platform) != -1 || errno != EACCES)
			_exit(1);
		_exit(ioctl(fd, IRREVIA_INTEGRITY_INVENTORY, &inventory) == -1 &&
		      errno == EACCES ? 0 : 1);
	}
	ASSERT_EQ(child, waitpid(child, &status, 0));
	ASSERT_TRUE(WIFEXITED(status));
	EXPECT_EQ(0, WEXITSTATUS(status));
	close(fd);
}

TEST_HARNESS_MAIN
