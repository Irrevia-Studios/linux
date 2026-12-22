/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2026 Irrevia Studios */

#include <linux/init.h>
#include <linux/linkage.h>

	.section .rodata, "a"
SYM_DATA_START(irrevia_exec_manifest)
	.incbin CONFIG_IRREVIA_EXEC_MANIFEST
SYM_DATA_END_LABEL(irrevia_exec_manifest, SYM_L_GLOBAL, irrevia_exec_manifest_end)

	__INITRODATA
SYM_DATA_START(irrevia_exec_manifest_signature)
	.incbin CONFIG_IRREVIA_EXEC_MANIFEST_SIGNATURE
SYM_DATA_END_LABEL(irrevia_exec_manifest_signature, SYM_L_GLOBAL,
		   irrevia_exec_manifest_signature_end)
