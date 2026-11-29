.. SPDX-License-Identifier: GPL-2.0

=================
TTY IOCTL Helpers
=================

.. kernel-doc:: drivers/tty/tty_ioctl.c

.. kernel-doc:: include/linux/tty.h
   :identifiers: tty_get_baud_rate

TIOCSTI policy
--------------

``dev.tty.tiocsti_enabled`` defaults to 1, which applies the existing
TIOCSTI access checks, including ``dev.tty.legacy_tiocsti``. Set it to 0
to return ``EIO`` for new TIOCSTI requests, including from privileged
callers, before reading the input byte. Writes accept 0 or 1 and require
``CAP_SYS_ADMIN`` in the initial user namespace.
