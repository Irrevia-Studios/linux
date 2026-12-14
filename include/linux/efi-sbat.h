/* SPDX-License-Identifier: GPL-2.0 */
/* Shared assembly for the SBAT section of EFI kernel images. */
#ifndef _LINUX_EFI_SBAT_H
#define _LINUX_EFI_SBAT_H

	.pushsection ".sbat", "a", @progbits
#if CONFIG_IRREVIA_KERNEL_ROLLBACK_INDEX > 0
#include <generated/utsrelease.h>
#include <linux/stringify.h>

	.ascii "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
	.ascii "irrevia,", __stringify(CONFIG_IRREVIA_KERNEL_ROLLBACK_INDEX)
	.ascii ",Irrevia Studios,linux,", UTS_RELEASE, ",https://github.com/Irrevia-Studios/linux\n"
#else
	.incbin CONFIG_EFI_SBAT_FILE
#endif
	.popsection

#endif /* _LINUX_EFI_SBAT_H */
