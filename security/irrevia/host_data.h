/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 Irrevia Studios */
#ifndef _SECURITY_IRREVIA_HOST_DATA_H
#define _SECURITY_IRREVIA_HOST_DATA_H

#include <linux/init.h>

struct lsm_blob_sizes;
struct lsm_id;

#ifdef CONFIG_SECURITY_IRREVIA_HOST_DATA_INTEGRITY
extern struct lsm_blob_sizes irrevia_host_data_blobs;
void __init irrevia_host_data_init(const struct lsm_id *id);
#else
static inline void irrevia_host_data_init(const struct lsm_id *id)
{
}
#endif

#endif
