.. SPDX-License-Identifier: GPL-2.0

====================================
Executable stacks and modified files
====================================

``CONFIG_DENY_EXECSTACK_EXECMOD`` applies a system-wide memory protection
policy on MMU kernels. It is enabled by the Irrevia x86-64 defconfig.

An ELF executable or interpreter with an executable ``PT_GNU_STACK``
or a writable executable ``PT_LOAD`` segment fails at ``execve()`` with
``EACCES``. The initial stack, ``MAP_STACK`` mappings, growing stack
mappings and hardware shadow stack mappings cannot gain execute permission.
``mprotect()`` and ``pkey_mprotect()`` also check the mapping containing the
calling thread's stack pointer.

Private file mappings can execute the original file contents. Requests to
make them both writable and executable or to add execute permission after
they have acquired copy-on-write state fail with ``EACCES``. Writes into
an executable private file mapping and userfaultfd operations that
substitute private pages in one are denied as well.

Ordinary anonymous executable mappings remain available subject to other
memory protection policies. The kernel identifies stacks from mapping
metadata and the calling stack pointer during a protection change.
Programs can change their stack pointer within ordinary mappings without
asking the kernel to change their permissions.
