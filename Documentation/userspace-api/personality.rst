.. SPDX-License-Identifier: GPL-2.0

Process personality
===================

``personality()`` queries or changes the calling thread's execution-domain
settings. Pass ``0xffffffff`` to read the current personality. A successful
change returns the previous personality.

Setting any of the following flags through ``personality()`` fails with
``EINVAL`` and leaves the current personality intact.

* ``READ_IMPLIES_EXEC`` lets read permission imply execute permission.
* ``ADDR_NO_RANDOMIZE`` disables address-space randomization.
* ``ADDR_COMPAT_LAYOUT`` selects the legacy virtual memory layout.
* ``MMAP_PAGE_ZERO`` requests a mapping at address zero on a subsequent exec.

The check applies to both individual flags and personality values that
include a flagged compatibility behavior. ELF loaders apply their own ABI
selection during exec.
