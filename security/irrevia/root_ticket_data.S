/* SPDX-License-Identifier: GPL-2.0 */

#include <linux/linkage.h>

	.section .rodata, "a"
SYM_DATA_START(irrevia_root_ticket_certificate)
	.incbin CONFIG_IRREVIA_ROOT_TICKET_CERTIFICATE
SYM_DATA_END_LABEL(irrevia_root_ticket_certificate, SYM_L_GLOBAL,
		   irrevia_root_ticket_certificate_end)
