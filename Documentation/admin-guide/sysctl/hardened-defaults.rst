.. SPDX-License-Identifier: GPL-2.0

Hardened sysctl defaults
========================

``CONFIG_HARDENED_SYSCTL_DEFAULTS`` sets the following startup values when
the corresponding feature is built. Existing sysctl permissions and write
handlers apply. The Irrevia x86_64 defconfig selects this option.

.. list-table::
   :header-rows: 1

   * - Sysctl
     - Default
     - Effect
   * - ``kernel.dmesg_restrict``
     - 1
     - Restrict access to the kernel log to callers with the required privilege.
   * - ``kernel.kptr_restrict``
     - 2
     - Mask kernel pointers printed with ``%pK``.
   * - ``kernel.io_uring_disabled``
     - 1
     - Restrict creation of new io_uring instances to authorized callers.
   * - ``kernel.unprivileged_bpf_disabled``
     - 2
     - Start with unprivileged BPF disabled and allow later administrative changes.
   * - ``kernel.yama.ptrace_scope``
     - 2
     - Require ``CAP_SYS_PTRACE`` for ptrace under Yama.
   * - ``fs.protected_hardlinks``, ``fs.protected_symlinks``
     - 1
     - Restrict hardlink creation and symlink following.
   * - ``fs.protected_fifos``, ``fs.protected_regular``
     - 2
     - Protect FIFO and regular-file opens with ``O_CREAT`` in group- or
       world-writable sticky directories.
   * - ``vm.memfd_noexec``
     - 1
     - Make new memfds non-executable and seal that state unless execution is
       explicitly requested with ``MFD_EXEC``.
   * - ``dev.tty.ldisc_autoload``
     - 0
     - Require ``CAP_SYS_MODULE`` to autoload TTY line disciplines.
   * - ``net.core.bpf_jit_harden``
     - 2
     - Harden BPF JIT output for all users.
   * - ``net.core.bpf_jit_kallsyms``
     - 0
     - Suppress export of JIT-generated symbol addresses.
   * - ``net.core.fb_tunnels_only_for_init_net``
     - 1
     - Create automatic fallback tunnel devices only in the initial network namespace.
   * - ``net.core.tstamp_allow_data``
     - 0
     - Require ``SOF_TIMESTAMPING_OPT_TSONLY`` for transmit timestamps from
       callers without ``CAP_NET_RAW`` in the initial user namespace.
   * - ``net.ipv4.conf.{all,default}.accept_redirects``
     - 0
     - Decline IPv4 ICMP redirects at startup.
   * - ``net.ipv4.conf.{all,default}.send_redirects``
     - 0
     - Start with sending IPv4 ICMP redirects disabled.
   * - ``net.ipv4.conf.default.accept_source_route``
     - 0
     - Decline IPv4 source-routed packets by default on new interfaces.
   * - ``net.ipv4.raw_l3mdev_accept``
     - 0
     - Scope unbound raw sockets to their L3 domain.
   * - ``net.ipv4.tcp_rfc1337``
     - 1
     - Preserve TCP TIME-WAIT sockets in response to resets as specified by RFC 1337.
   * - ``net.ipv6.conf.{all,default}.accept_redirects``
     - 0
     - Decline IPv6 redirects at startup.
   * - ``net.ipv6.conf.{all,default}.accept_source_route``
     - -1
     - Disable acceptance of IPv6 type 2 routing headers for source routing.

The normal namespace rules apply. A child PID namespace inherits the effective
``vm.memfd_noexec`` policy of its parent. Network namespaces use their usual
interface configuration templates and inheritance settings. Changing IPv4
forwarding can reset ``conf.all.accept_redirects``. Apply the desired redirect
policy after configuring forwarding on routers.
