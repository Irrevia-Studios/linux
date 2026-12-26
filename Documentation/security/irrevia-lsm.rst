.. SPDX-License-Identifier: GPL-2.0
.. Copyright (C) 2026 Irrevia Studios

Irrevia LSM hook inventory
==========================

The Irrevia design combines Trusted Executable Paths, Boot Integrity
Enforcement, Application Permissions, Host Process Integrity, and Verified
Root Rollback Protection. Native code establishes the security facts and
enforces mandatory decisions. BPF LSM programs can apply additional policy
using kernel-established facts. The permission service authorizes app
operations at restartable boundaries.

LSM selection and execution context
-----------------------------------

``security/lsm_init.c`` uses ``CONFIG_LSM`` and accepts ``lsm=`` at boot.
The Irrevia defconfig selects Landlock, Lockdown, Yama, LoadPin, SafeSetID,
SELinux, IPE, Trusted Executable Paths, Application Permissions, Host
Process Integrity, integrity, and BPF. IMA and EVM register at the end
when compiled. Boot Integrity registers early and the defconfig enables
it with ``boot_integrity=on``. Application Permissions and Host Process
Integrity also require the release build to supply the signed executable
manifest. Merge those inputs before resolving the defconfig. An omitted
Irrevia LSM lets boot proceed. Application
Permissions and Host Process Integrity log a warning if they were built
and left out of the effective stack.

The native dispatcher in ``security/security.c`` stops a permission check
at a denial. A BPF LSM policy must preserve previous BPF return values
that deny the operation. For BPF attachment, check the hook's BTF ID against
``sleepable_lsm_hooks`` in ``kernel/bpf/bpf_lsm.c`` and inspect every caller
for held locks. For example, ``mmap_file`` is listed there, while
``file_mprotect`` runs under the mmap write lock and is absent from the
list. Exec hooks run during a credential transition under the task's exec
credential guard. Keep permission-service waits out of those hooks.

Exec identity and PID 1
-----------------------

The opt-in Application Permissions LSM establishes image and principal
evidence in the pending exec credentials. Select ``irrevia_app_permissions``
in ``CONFIG_LSM`` or the authenticated boot LSM order. The LSM reports a
manifest-backed principal or an artifact-specific SHA-384 identity. The
effective record carries its original UID and user namespace. An app that
execs a manifest-approved system image or helper retains its app principal
and scope. A fresh app principal takes its UID and user namespace from
the new credentials. The loaded image retains its own measurement. Exec
publishes the record on success and fork inherits it. The ``LSM_ATTR_CURRENT`` result for
``LSM_ID_IRREVIA_APP_PERMISSIONS`` exposes this evidence to the current
process. It has the form ``<manifest|sha384>:<principal> uid=<uid>
userns=<inum> image=sha384:<digest> purpose=<number> inherited=<0|1>
module_admission=<errno> interpreters=<count> build_trusted=<0|1>
system_scope=<0|1> pid1_qualified=<0|1>``.
A purpose of zero denotes an image without a manifest match. Qualification
for system authority requires the separate admission checks below.

For an effective build-trusted principal, the optional ``id`` field is
``ID:0`` for a qualified initial-user-namespace root role. For a nonzero
effective host UID, it is ``ID:0:<uid>:<path>``, where the path is the
unpadded base64url encoding of the principal's verified installed name.
The scope UID and principal fields still identify the original authority
after helper exec or a credential change.

Build the manifest with ``scripts/irrevia/exec-manifest.py``. Each input
line has a purpose, a 32-byte hexadecimal principal, an absolute installed
path, and the source image path, separated by tabs. The output starts with
the ASCII bytes ``IRREVIA-EXEC-1`` and a newline, followed by a little-endian
32-bit record count. Each record contains the SHA-384 of the installed path,
the SHA-384 of the complete image, the 32-byte principal, one purpose byte,
then the path's little-endian 32-bit offset and 16-bit byte length. The path
table directly follows the records. Each name is followed by a NUL byte.
Sort by the two digests and require each pair to be unique. Purpose values
1 through 7 in the low six bits represent ``app``, ``system``, ``helper``,
``init``, ``broker``, ``code``, and ``module``. The optional
``--host-data-readers`` and ``--bpf-loaders`` files list canonical absolute
paths, one per line. They set bits ``0x40`` and ``0x80``, respectively, on
existing ``system``, ``init``, ``helper``, and ``broker`` entries. Blank
lines and lines starting with ``#`` are accepted. The grants apply to the
actual executing image in a qualified host-root process.

Sign the output as detached DER PKCS#7 with the module build key. Set
``CONFIG_IRREVIA_EXEC_MANIFEST`` and
``CONFIG_IRREVIA_EXEC_MANIFEST_SIGNATURE`` to the manifest and signature
paths before enabling ``CONFIG_SECURITY_IRREVIA_APP_PERMISSIONS``. The
kernel verifies the signature and sorted records before userspace starts.
It matches the held exec file against the initial root's canonical path
and the measured bytes. A code-only entry supplies executable mapping
evidence for runtime admission.

Sign publisher executables after stripping and other build-time changes.
Use ``scripts/sign-file -c sha384 publisher.key publisher.pem app signed-app``.
The output ends in the standard module signature trailer, with one
PKCS#7 signer and its X.509 certificate. The kernel reads publisher tags
from the held executable. For an ML-DSA certificate, use
``scripts/sign-file -c none publisher.key publisher.pem app signed-app``
with OpenSSL 4.0 or newer. The same trailer supports ML-DSA-44,
ML-DSA-65, and ML-DSA-87.
The ``principal_publisher`` and ``image_publisher`` fields contain the
SHA-384 of the supplied SubjectPublicKeyInfo. The corresponding
``principal_trailer`` and ``image_trailer`` fields contain the SHA-384 of
the appended PKCS#7. The principal fields follow app identity through
helper exec. Ordinary publisher trailers supply metadata for the daemon's
app database. Missing or malformed publisher metadata leaves the ordinary
artifact identity available. The daemon associates saved grants with its
authenticated app ID and UID scope.

For a build-manifest entry, the kernel verifies any appended ELF
signature over the file prefix. The ``principal_signer`` and
``image_signer`` fields report verified signer evidence. ID 0 requires
the signed build manifest and native module admission checks. IPE and the
other active LSMs enforce their own execution policies.

``CONFIG_SECURITY_IRREVIA_SYSTEM_ROLES`` activates privileged execution
admission. Global PID 1 must exec an admitted ``init`` entry, including
on re-exec. Host root and ``CAP_MAC_ADMIN`` require a system role at
execution and credential changes. ``CONFIG_IRREVIA_FIRST_REGULAR_UID``
defines the first regular account. An admitted app at a regular UID
retains UID scope, as does an app invoking a system helper. Protected
roles use ``AT_SECURE`` and the boot profile's ``no_new_privs`` setting.

UID 0 in a child user namespace uses ordinary app exec policy. Manifest
entries can still identify its apps. Host PID 1 and broker authority
require the initial user namespace. A task with host credentials in a
separate mount or PID namespace remains subject to host role admission.

The kernel holds the approved main ELF file against writes while its
protected credentials can be used. Separately opened ELF interpreters
and executable dependencies require fs-verity and manifest admission.
Anonymous executable mappings, writable executable mappings, and exec
transitions with no admitted file are denied in protected roles. A
protected payload that dispatches through a script interpreter needs
the authenticated runtime integration before it can qualify.

``CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER`` enables the opt-in
permissions service bootstrap. Global PID 1 must directly fork the
process that execs the build-approved ``broker`` image at
``/permissionsd``. The held executable must reside on the initial
userspace root's direct read-only filesystem, backed by a signed and
locked dm-verity mapping. The kernel qualifies the image for a system
role, forces ``AT_SECURE`` and inheritable MDWE, and preserves
``no_new_privs`` and Host Process Integrity coverage.

The authenticated process opens ``/sys/kernel/security/irrevia_permissionsd``
and calls ``IRREVIA_BROKER_READY`` after loading its initial policy. Until
a live broker reports readiness, exec admits only qualified system roles.
Check-only exec also requires a ready broker in this profile.
An authenticated broker can use ``IRREVIA_BROKER_IDENTITY`` to get the
identity record described above for the task referenced by a pidfd.
The request provides a buffer and size in bytes. A too-small buffer
returns ``-ERANGE`` and the required size including the trailing NUL.
The handle grants access to the verified broker execution instance.
Closing the broker handle or loss of that instance blocks new ordinary
exec again.

With ``CONFIG_SECURITY_IRREVIA_PTRACE_EVIDENCE``, broker identity queries
also return ``ptrace_observed=0`` or ``ptrace_observed=1``. The field records
committed debugger relationships. An authorization check or failed attach
leaves the field alone. A completed attach, seize or trace-me relationship
sets it for all users of the address space. Detach keeps the recorded
history. Fork inherits the current value and exec carries it into the
replacement execution state.

The kernel copies the flag before publishing a new task, under the
task-list lock that also serializes ptrace links. A leaf lock serializes
setting the flag with replacing the shared exec state. The broker takes
the target's exec update lock while it collects the credential and ptrace
evidence. This field is scoped to ptrace. Process Integrity Guard
enrollment also requires coverage of the other observation channels.

* ``security_bprm_creds_for_exec()`` runs in ``bprm_execve()`` after
  ``prepare_bprm_creds()`` and ``check_unsafe_exec()``. Inspect the original
  file and the pre-exec subject here. ``AT_EXECVE_CHECK`` stops after this
  hook. An interpreter using that flag must bind a successful check to the
  same file version it subsequently consumes.
* ``security_bprm_check()`` runs in ``search_binary_handler()`` for each
  image presented for format handling. Record the original payload and
  resolved interpreter images in the pending exec state. In the ELF path,
  the ``PT_INTERP`` file is separately opened before ``begin_new_exec()``.
  ``security_bprm_check_interp()`` provides that held interpreter to the
  admission query. Each interpreter in a manifest-backed chain needs a
  matching code or helper entry and a successful module-policy query.
  A direct invocation of the dynamic linker
  needs an authenticated target and launch path for system authority.
* ``security_bprm_creds_from_file()`` runs in ``begin_new_exec()`` after
  ``bprm_fill_uid()``. Combine the candidate credentials, the old principal,
  and the verified current image here. Account for the distinct file used
  by ``execfd_creds``. The committing and committed hooks return void and
  run around ``commit_creds()``. Use them for notifications and lifecycle
  work after the fallible admission decision.
* Credential blobs have prepare, blank allocation, transfer, and free
  hooks. Stage an immutable principal reference in the new credential and
  release it on failure or credential reclamation. Fork can share the
  complete record. A credential transition preserves its recorded UID
  and container scope. Establish kernel-worker and unclassified bootstrap
  identities explicitly.
* Separate effective principal, host UID and container scope, trust class,
  and derivation from current-image evidence. The authenticated manifest
  or install binding supplies the principal and canonical installed name.
  A system helper may use its own verified image while carrying the
  caller's app principal. Identity evidence stays distinct for apps that
  share a signer or qualify for the same trust class.
* Qualify global PID 1 through the same pre-commit decision for its first
  image and each successful re-exec. Bind qualification to an explicit
  boot role and verified code. The post-handoff image must also match the
  approved root when rollback enforcement is active. A broker bootstrap
  transition needs an authenticated role and the required MDWE,
  ``AT_SECURE``, ``no_new_privs``, and Host Process Integrity facts.

Application instance grants
~~~~~~~~~~~~~~~~~~~~~~~~~~~

``CONFIG_SECURITY_IRREVIA_APP_GRANTS`` enables native enforcement by
``irrevia_app_permissions``. Ordinary exec creates an app instance. Fork
and exec of an approved helper with the inherited app principal carry the
instance in the same effective UID and user namespace. A separate app exec
gets a new instance, including when the images share a publisher or UID.

The broker's identity response includes ``grant_instance``,
``grant_generation``, ``policy_generation``, ``grant_uid`` and
``grant_userns`` for an eligible target. ``grant_uid`` is the current
effective UID in the host. If a regular user entered a subordinate user
namespace, ``sandbox_uid`` identifies the original host account for
consent and storage bindings. Changing the effective UID in that sandbox
starts a new grant instance for the same account. Supply a pidfd and
the three generation and instance fields with ``IRREVIA_BROKER_SET_GRANT``.
The kernel uses the target's credentials and rejects stale instances,
grant generations or policy generations with ``-ESTALE``. Read a fresh
identity before submitting or retrying a verdict.

Each verdict selects a permission and a future absolute ``CLOCK_BOOTTIME``
expiration in nanoseconds. Use zero to revoke that permission. Every
successful update advances the instance's grant generation. The
authenticated broker can advance the policy generation with
``IRREVIA_BROKER_RESET_GRANTS`` to invalidate the current grants across
all instances without closing the service. Service death, exec out of the
verified role, or handle closure also invalidates existing grants. A new
session starts with a fresh policy generation. An account reset also advances
the grant generation for each instance of that account, invalidating queued
requests and prior identity snapshots for those instances.

``IRREVIA_PERMISSION_CAMERA`` covers V4L2 receiving video and video
metadata capture nodes. ``IRREVIA_PERMISSION_MICROPHONE`` covers ALSA PCM
and compressed capture. Drivers identify the resource at open. Read, write,
native and compat ioctl, mmap, increases in mapping protections, descriptor receipt,
and io_uring commands check the acting app's current grant on the marked
file. The record follows the file description including across ``dup()``,
fork and kernel-mediated descriptor passing. Qualified host roles rely on
the ordinary stacked access rules. V4L2 output, memory-to-memory devices
and ALSA PCM playback retain their regular paths. VB2 capture DMA-BUF
exports carry the capture classification. Importing or mapping a marked
buffer through DMA-BUF, and receiving its descriptor, require a live grant.

``IRREVIA_PERMISSION_USER_NAMESPACE`` gates user namespace creation at the
hook shared by ``clone()``, ``clone3()`` and ``unshare()``. A grant in the
original namespace confers no authority on the new namespace. Existing
kernel limits still apply. ``IRREVIA_PERMISSION_EXEC_MEMORY`` covers
anonymous and memory-backed executable mappings, writable executable
mappings, and comparable ``mprotect()`` transitions. Native MDWE, IPE,
and the other executable mapping restrictions continue to apply. Revocation
applies to future mapping or protection requests.

Camera, microphone and KVM opens can wait for a verdict, as can user
namespace creation. Other checks use cached verdicts and can report a
permission miss for a later retry. The profile blocks io_uring SQPOLL
because its shared queue cannot establish an app
identity for each submission, and rejects personality switches across
app instances. Ordinary stacking and DAC checks still apply. Revocation
controls subsequent checks. Previously mapped or queued buffers and streams
delivered by other services need mediation at their own delivery boundaries.
Consent, restartable waits and client authorization in those services
require a cooperating permissions service.

Scoped file access
~~~~~~~~~~~~~~~~~~

``CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE`` enables scoped file grants on
filesystems enrolled by the authenticated broker. Pass a filesystem-root
descriptor to ``IRREVIA_BROKER_MANAGE_STORAGE`` before exposing that
filesystem to apps. The enrollment applies to the superblock, including
its paths through bind mounts. Verified system files and public read-only
packages can stay outside the managed data filesystems. The file hooks
skip this policy on ordinary unmarked filesystems. A signed or read-only
filesystem holding private data can be enrolled.

The daemon can bind a stable app ID, account UID and logical sandbox scope
to a live kernel instance with ``IRREVIA_BROKER_BIND_FILE_OWNER`` before
issuing that instance's first file grant. The daemon authenticates the
launch and reuses the saved binding for an approved sandbox on the next
boot. The label contains the stable binding. The numerical user namespace
ID is available for live identification and is never written to the
label. Cached grants remain tied to the live credentials and user
namespace of the current app instance. A namespaced binding requires a
nonzero sandbox scope. An initial-namespace instance without a broker
binding uses its build-manifest principal or measured artifact identity
and its recorded host UID. Other instances can receive explicit file
grants without a trusted ownership match.

A standalone ELF uses the same kernel identity and broker interface. A
filesystem-backed program can run directly from a user directory when its
launcher has the necessary file access and the active execution policies
permit it. During ``execve()``, checks for reads of the pinned executable
use the credentials that opened it, including after the new app credentials
are installed for ELF loading.

Use ``IRREVIA_BROKER_SET_FILE_GRANT`` with the resolved file or directory
descriptor, the app's pidfd, and the instance and generation fields from
the identity API or a matching event. A grant can approve read, write and
create operations independently. Full access admits the requested operation.
Limited directory access admits creation and access to files with matching
ownership. A cached deny covers its subtree, including cached allows for
individual descendants. Removing a rule with ``IRREVIA_FILE_GRANT_REVOKE``
and a zero expiration causes future checks to look up the current policy.
The kernel always checks the applicable grant before consulting ownership.
For example, denying Downloads blocks future reads of a file the app
created there, even from an existing open descriptor. Directory names and
entries remain visible.

On supported filesystems the kernel records creation provenance in
``security.permissionsmanager``. The tag is authenticated against the
filesystem and its stable inode handle. The enrollment can supply an
``IRREVIA_STORAGE_PERSISTENT_OWNER`` key to verify labels from earlier
boots. Keep that key in the daemon's protected storage. Without a supplied
key the kernel uses a fresh enrollment key. Filesystems without security
xattrs can be enrolled and use explicit decisions for files with unknown
ownership. The kernel can also retain observed creation provenance for
the lifetime of the inode. Ordinary xattr operations cannot replace the
ownership label.

The daemon can poll its broker descriptor and dequeue misses with
``IRREVIA_BROKER_NEXT_FILE_EVENT``. Each delivered event contains the exact
resolved object as an ``O_PATH`` descriptor, a pidfd and the grant snapshot.
The queue is bounded and reports misses at a limited rate per app instance.
A valid cached verdict and a limited-access ownership match take the local
path. A denied syscall can be retried after the daemon installs a verdict.
No VFS hook waits for the daemon to answer. Added mapping rights and new
maps are checked, while memory already mapped at the time of revocation
remains accessible through that mapping.

Module-equivalent admission
---------------------------

IMA and EVM can use the kernel's verification of a dm-verity root
signature. This applies to a read-only native filesystem whose data and
metadata are covered by the signed mapping. Ext4 with its journal on the
same device, EROFS without external data, SquashFS and ROMFS are supported.
The kernel pins the original mapping for the mounted lifetime. The
selected dm-verity trust paths apply independently of any IMA or EVM keys.
EVM returns success for protected metadata on this filesystem without
checking a ``security.evm`` label.

For file reads, execution and executable mappings, a matching signed
manifest entry on this filesystem satisfies IMA appraisal. IMA caches
the image digest with the inode and uses the file's current canonical
path for each decision. IMA still follows its measurement policy.

The static usermode-helper dispatcher needs its own matching executable
manifest entry when Application Permissions is active. Any interpreter
used to launch it needs an admitted helper or code entry. Executables
started by the dispatcher go through the ordinary exec policy. The kernel
checks the dispatcher against the manifest even when IMA is disabled.

``finit_module()`` checks syscall authority with ``may_init_module()``
before reading through ``kernel_read_file()``. The compressed route passes
``READING_MODULE_COMPRESSED`` and appraises the decompressed image with
``security_kernel_post_read_file()`` and ``READING_MODULE_DECOMPRESSED``.
A ``module`` manifest entry may describe the installed module bytes, the
compressed package, or the unpacked module at the package's installed
path. IMA accepts a matching entry on the signed verity filesystem and
still measures the unpacked image when measurement policy asks for it.
Module entries confer module appraisal trust and carry no executable
identity. The memory-based ``init_module()``
route uses ``security_kernel_load_data()`` and the corresponding post-load
hook. ``module_sig_check()`` checks the signature and adjusts the module
length before parsing ELF sections. Signature verification, actual load
authority, and permission to load modules at runtime are distinct checks.

``CONFIG_MODULE_SIG_BUILD_KEY_ONLY`` supplies an opt-in exact signer for
actual module admission. The certificates extracted from ``MODULE_SIG_KEY``
populate a private keyring that must contain a single key. Verification uses
the module PKCS#7 format and revocation checks and verifies the signature
directly with that key. This prevents either another built-in key or a
certificate issued by the build key from authorizing a module. The build
workflow supplies the public certificate and handles private-key retirement.

The executable identity records the result of
``security_kernel_module_admission()`` for a manifest-matched payload. Hold
the exact file against writes until the query completes, including through
interpreter dispatch. The query checks each active provider of the pre-read
and post-read module-file hooks, using the actual current subject. At least
one native LSM must authorize the file. A manifest match and a successful
query provide evidence for the later privileged execution decision.

The first global PID 1 can start as a self-contained ELF with a matching
signed ``init`` entry on the initramfs or authenticated dm-verity root.
This first exec may proceed before SELinux loads its initial policy,
LoadPin establishes a pin, or IMA has an appraisal rule for the file.
A native provider such as enforcing IPE must still approve it. Ordinary
policy denials still apply, and later execs use the full admission check.

* SELinux's ``selinux_kernel_load_from_file()`` checks the current SID,
  descriptor use, and ``SYSTEM__MODULE_LOAD`` against the file SID.
  The admission query requires an initialized, enforcing policy and
  applies the same permissions with strict AVC decisions.
* IPE maps ``READING_MODULE`` to ``IPE_OP_KERNEL_MODULE`` and checks
  execution separately through its exec and executable-mapping hooks.
  Admission requires a matching allow rule for the module operation in
  enforcing mode, including the boot-verified cutoff.
* IMA in enforcing appraisal mode accepts verified executable manifest
  evidence from the signed verity filesystem. Otherwise IMA applies the
  module appraisal rule and verifies the file's ``security.ima`` evidence
  against a fresh digest. This appraisal uses a private measurement
  record and disables appraisal repair.
* LoadPin's ``loadpin_check()`` can establish the first filesystem pin.
  The admission query accepts an established enforcing pin or an approved
  verity device without establishing a new pin.
* BPF can apply additional rules through ``kernel_module_admission``. Its
  return value can deny admission. The native decisions supply the
  required evidence.

Closed module-loading state and ``CAP_SYS_MODULE`` remain checks on the
actual module syscall. Before enabling ID 0, exercise a
revoked key, an unrelated built-in key, a valid signature for the wrong
artifact purpose, and a denial by each required LSM.

Executable authority and boot integrity
---------------------------------------

``CONFIG_SECURITY_IRREVIA_BOOT_INTEGRITY`` installs an early LSM on x86-64.
It activates from the firmware-reported Secure Boot state or from
``boot_integrity=on``. The activation is monotonic through boot and needs
read-only kernel data. The securityfs ``irrevia_boot_integrity`` file
reports the firmware state, active policy, and the ``no_new_privs`` setting.

On EFI boots where the loader leaves Secure Boot state unset, Boot Integrity
queries the firmware after the EFI runtime workqueue is ready. The result
describes the firmware's Secure Boot state. Kernel image provenance requires
separate evidence.

While active, the kernel forces secure execution, requires module
signatures, and raises early Lockdown to confidentiality. Lockdown can
only increase from the mode requested by the build or command line.
It handles hibernation, resume, and restricted kernel interfaces.
The Irrevia policy also denies all kexec loads, including signed images,
and native probe registration. It rejects BPF tracing, raw tracepoints,
probe and perf programs, kernel extensions, and other unapproved types.
It admits a program for an approved system use, such as cgroup device
filtering, when the built-in keyring verifies the program signature or
the signed manifest authorizes the qualified process loading it. List the
canonical path of the systemd loader in ``--bpf-loaders`` when it should
be allowed to load programs it generates locally. Ordinary BPF capability,
verifier, and attachment checks still apply.

Writing ``1`` to ``/sys/kernel/bpf_jit_cutoff`` closes native code
generation until reboot. Approved programs that support interpretation
can load after the cutoff when the interpreter is built. BPF LSM programs
must be loaded and attached before the cutoff. The cutoff also closes
cgroup LSM link updates. Established BPF LSM attachments keep running.

``CONFIG_IRREVIA_BOOT_NO_NEW_PRIVS`` defaults on for this build profile.
It applies before exec credential preparation, including for the first
userspace process. The kernel build controls this setting.

``CONFIG_SECURITY_IRREVIA_TEP`` checks the held file at exec, opened
interpreter, executable mmap, and mprotect decisions. Select
``irrevia_tep`` in the authenticated stack. The owner list
``CONFIG_IRREVIA_TEP_OWNER_UIDS`` permits initial-namespace owners
through UID 1000, with host UID 0 always trusted. The same checks apply
wherever a package is mounted. An ordinary user holding host authority
to change ownership or permissions cannot use it to gain TEP approval.

The kernel checks the underlying file and each directory up to the mount
namespace root. It examines file and directory owners, mode bits, and the
effective POSIX ACL write grants, including on read-only mounts. An ACL
whose write authority cannot be established from cache blocks executable
access. The mount and rename sequences must stay stable through the walk.
The policy applies the same write-authority check to original mounts,
inherited views, and file and directory bind mounts on supported local
filesystems. Bind mounts share the backing inode with other views, so
its mode and ACL checks also apply to a read-only bind. Detached and
idmapped mounts and opaque backing such as OverlayFS or remote
filesystems require separate policy before they can provide executable
paths.

Track mutable file history from inode creation. Ownership or permission
changes, ACLs, writable descriptors, and shared writable mappings can
expose an inode to a user. The exposure survives later permission
changes and applies across aliases of that inode. Host UID values
above 1000 and writers in child user namespaces are untrusted for this
purpose. A mutable inode with unavailable history requires a fresh
trusted installation. Eviction, remount, and reboot can leave history
unavailable. Admission can instead use a single-device read-only
filesystem mounted on an enforcing dm-verity table with locked backing
devices. Configure executable authenticity through enforcing IPE
policy, including for store packages on signed dm-verity images.

* ``security_mmap_file()`` runs before mapping in both the user mmap path
  and ``vm_mmap()``. ``security_file_mprotect()`` sees effective protection
  changes, including cases where personality changes the requested flags.
  Apply Trusted Executable Paths to the held backing file and its ancestry.
  Resolve initial-namespace ownership, substitution rights, ACLs, aliases,
  idmapping, and mount provenance. A system role needs immutable trusted
  code at every executable mapping, including loaders and shared objects.
* Review write alias creation and later permission changes alongside the
  exec decision. IPE and SELinux already check executable mappings and
  native MDWE restrictions apply independently. Apply scoped app policy to
  anonymous executable memory with a restartable authorization point.
* ``capset``, UID/GID transitions, and ``task_prctl`` expose proposed
  changes. Check effective and retained host authority at native credential
  transitions and actual operations, including ambient capability changes.
  The mandatory capability set includes ``CAP_MAC_ADMIN``. Evaluate
  ``CAP_SYS_MODULE`` and ``CAP_MAC_OVERRIDE`` against service requirements.
* EFI's secure boot result feeds ``arch_get_secureboot()`` for existing
  integrity policy. Latch Boot Integrity Enforcement using authenticated
  boot inputs. Establish default ``no_new_privs`` before the first exec
  credential decision and set secure execution before ELF supplies
  ``AT_SECURE``. A boot flag that can weaken policy needs the same
  authentication as the profile selecting the root and LSMs.
* ``kexec_load()`` checks lockdown. In the file path, the existing lockdown
  decision is tied to signature verification failure. Add an independent
  native check for Boot Integrity Enforcement before either kexec path
  commits, including validly signed images. Trace the hibernation and
  resume entry points in ``kernel/power/hibernate.c`` separately.
* BPF syscall admission, program loading, attachment and use have separate
  boundaries. Use ``security_bpf()``, ``security_bpf_prog_load()``, and
  the relevant native attachment checks. Cover links, pinned objects,
  tokens, and map permissions. Review kprobes and ftrace, perf, and BPF
  tracing that reaches kernel state through other paths. The signed
  executable manifest identifies approved system loaders.

Permissions and protected processes
-----------------------------------

``CONFIG_SECURITY_IRREVIA_HOST_INTEGRITY`` protects qualified system
roles in the initial user namespace. Enable ``irrevia_host_integrity``
with Application Permissions in the authenticated LSM stack. Ptrace
access checks also govern cross-task proc memory opens and ``pidfd_getfd()``.
``process_vm_readv()`` and ``process_vm_writev()`` return ``EPERM`` when
the target is a qualified system role in another thread group. This
includes verified gVisor callers and processes that share an address
space with the target.
Protect existing system roles from attach and prevent a traced process
from qualifying for a protected role on exec. The verified gVisor
executable selected by ``CONFIG_MSEAL_RUNSC_PATH`` can trace its direct
children with host root credentials and ``CAP_SYS_PTRACE``. Its exec
must qualify for ``CONFIG_MSEAL_RUNSC_EXCEPTION``. Standard ptrace
permissions and the rest of the active LSM stack still apply.

The guard also applies to signals directed by userspace. A protected
task can signal its own thread group under ordinary signal permissions.
Qualified global PID 1 can send ``SIGTERM``, ``SIGKILL``, ``SIGSTOP`` and
``SIGCONT`` to its protected children for supervision. Audit supervisory
signals and denials of guarded operations.

``CONFIG_SECURITY_IRREVIA_HOST_DATA_INTEGRITY`` records a regular file's
unprivileged write exposure as ``security.irrevia_untrusted_write`` with
the single byte ``0x01``. This covers writers in child user namespaces
and initial-namespace writers at or above ``CONFIG_IRREVIA_FIRST_REGULAR_UID``.
The marker persists across rename, hard links, and later permission
changes. File ownership labels remain separate. Qualified host roles
receive ``EACCES`` when opening or reading marked data, including through
an inherited descriptor, or making a new readable mapping of it. Existing
readable mappings retain their access. Writable shared mappings established
before a credential drop or fork can also retain their write access without
a file operation. Use ``--host-data-readers`` to identify the qualified
host-root executables that intentionally read unprivileged data.

Administrators can mark a separate mount with ``MOUNT_ATTR_UNTRUSTED_DATA``
in ``fsmount()`` or ``mount_setattr()``. A marked mount denies qualified
host reads without requiring xattrs on every file. Use ``AT_RECURSIVE``
with ``mount_setattr()`` to include existing submounts. The new attribute
is visible through ``statmount()`` and as ``untrusted_data`` in mountinfo.
Filesystems without the security xattr remain usable. Mark their mounts
when privileged services should stay away from them.

* ``file_open``, ``file_permission``, ``file_receive``, native and compat
  ioctl hooks, and mapping hooks cover different stages of handle use.
  Apply file scope and ownership to the actual resolved object. Include
  inherited FDs, SCM_RIGHTS, pidfd access, device mmap, and handles opened
  before the broker is ready. Combine device and socket checks with service
  rules for camera, audio, location, network, capture, and similar grants.
* ``security_create_user_ns()`` mediates namespace creation with the new
  credentials. Check ``userns_install()`` for entering an existing
  namespace. Host Process Integrity uses the initial user namespace as the
  host boundary. A private mount or PID namespace can contain a guarded
  host process. Enforce the policy at the receiving host endpoint.
* Review existing descriptors and later use, including proc memory writes.
  The permission service enforces higher-level IPC methods and relies on
  authenticated original identities across relays.

First verified root and handoff
-------------------------------

A positive ``CONFIG_IRREVIA_KERNEL_ROLLBACK_INDEX`` generates the SBAT
section directly in the x86 EFI image or EFI zboot. The ``irrevia``
record contains that generation and the kernel release string. The
build checks the assembled section before linking the image. A zero
index uses the ordinary ``CONFIG_EFI_SBAT_FILE`` path.

Release signing includes the generated section. The authenticated boot
authority enforces the SBAT floor, and release CI checks generation
reuse across distinct signed images.

``CONFIG_SECURITY_IRREVIA_VERIFIED_ROOT`` enables the native root gate.
Set ``CONFIG_IRREVIA_ROOT_TICKET_CERTIFICATE`` to the deployment's DER
public certificate and set its deployment identifier. Keep the issuer's
private key in the separate ticket-signing environment. The kernel
verifies tickets directly with the configured certificate. The build
rejects the module signing key for this purpose. The authenticated
configuration can require a
ticket through ``CONFIG_IRREVIA_ROOT_TICKET_REQUIRED``. An authenticated
EFI ``dbx`` or ``MokListXRT`` binary hash matching the configured SHA-256
enrollment marker also requires a ticket. The status distinguishes
unreadable firmware lists from confirmed absence. The build's enrollment
requirement applies regardless of the observed marker status.

During the initial userspace root phase, a process with host mount
authority can submit an attached CMS SignedData message and a 32-byte
nonce via ``IRREVIA_ROOT_SUBMIT_TICKET`` on
``/sys/kernel/security/irrevia_verified_root``. The message contains one
``irrevia_root_ticket_v1`` payload. Use the specified purpose, the exact
little-endian SBAT generation, deployment identifier, kernel release,
and the dm-verity algorithm and root digest. Zero-fill unused array
bytes and reserved fields. Include SHA-384 of the nonce and the hardware
ID and endorsement-key certificate commitments. Compute the latter
fields with HMAC-SHA-384 keyed by the nonce and prefixed by
``IRREVIA-HARDWARE-ID-V1\0`` and ``IRREVIA-TPM-EK-V1\0`` respectively.
The verified initramfs unseals the nonce and checks those device bindings.
The kernel compares the nonce digest and verifies the exact ticket
signer. Rotate the signing certificate through authenticated kernel
releases and select the corresponding issuer key for each release in
the catalog.

The first direct dm-verity mount requires the ticket's digest and an
enforcing, full-device table with locked backing devices. Use a covered,
read-only ext4, EROFS, squashfs, or ROMFS filesystem. The backing device
must already be locked when the filesystem first reads it. Device-mapper
stacks with a verity dependency wait until the direct root is approved.
Legacy mount
and ``fsmount()`` serialize competing candidates and pin the exact mount
only on success. Attach a detached approved mount with ``move_mount()``.
The first approved mount must be directly accessible via a mount
descriptor or legacy mount. Cloning it into a namespace descriptor
cannot publish that mount as the approved root.

``chroot()``, ``fchroot()``, and ``pivot_root()`` require the pinned
mount for the real-root handoff and then close ticket submission.
Post-handoff PID 1 and ``/permissionsd`` exec must use that same root.
Once the first root is approved, subsequent data mounts use the
ordinary stacked mount policies. The status reports acceptance and
handoff without exporting the nonce or device commitments.

TPM administration
------------------

``CONFIG_TCG_TPM_REQUIRE_ADMIN`` requires ``CAP_SYS_ADMIN`` in the
initial user namespace when a task submits TPM management commands to
the raw or resource-manager device. This includes clearing the TPM,
hierarchy administration, persistent storage provisioning, PCR bank and
reset controls, and vendor commands. Firmware physical-presence requests
and device cancellation use the same capability check. Ordinary TPM
operations such as reading PCRs, requesting random bytes, and using keys
remain subject to device permissions and TPM authorization.

Process integrity report
------------------------

Enable ``CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY`` and add
``irrevia_process_integrity`` to the active LSM list to expose
``/dev/irrevia-integrity``. An application opens the device read-only and
issues ``IRREVIA_INTEGRITY_REPORT`` with a
``struct irrevia_integrity_report_v1``. The input contains the version
and zero flags. The ioctl fills the record and clears all unused entries
and reserved bytes. The layout is identical for native and compat tasks.

Applications can also issue ``IRREVIA_INTEGRITY_REPORT_V2`` with a
``struct irrevia_integrity_report_v2``. Set ``v1.version`` to
``IRREVIA_INTEGRITY_VERSION_2`` and ``v1.flags`` to zero. Both formats use
the same authorization rules and the original ioctl retains its layout.

Version 3 uses ``IRREVIA_INTEGRITY_REPORT_V3`` with
``struct irrevia_integrity_report_v3``. Set ``v2.v1.version`` to
``IRREVIA_INTEGRITY_VERSION_3`` and ``v2.v1.flags`` to zero. The firmware
DMA protection opt-in comes from the platform's ACPI DMAR or IVRS table
on an EFI boot. It describes the firmware's advertised protection at boot.
The IOMMU registry and default translation fields describe the running
kernel. The firmware flag alone cannot establish that translation stayed
active throughout ``ExitBootServices()``.

The EFI stub queries HSTI before exiting boot services. The report gives
one of ``IRREVIA_HSTI_UNSUPPORTED``, ``IRREVIA_HSTI_FAILED``, and
``IRREVIA_HSTI_PASSED``. A passing result requires available firmware
tests to verify the required features. The stub hands off a one-byte
status and discards the firmware buffers. The kernel never receives
publisher IDs, test bitmaps, failure reasons, or EFI variable contents
through this handoff.

The authenticated permissions broker grants
``IRREVIA_PERMISSION_INTEGRITY_REPORT`` through the existing
``IRREVIA_BROKER_SET_GRANT`` ioctl. The pidfd must refer to the
process leader. The grant covers its exact credentials and expires at
the supplied boot-time timestamp. Forked processes need their own grant.
The descriptor stays bound to its opening process and credentials.
After exec, reopen the device and obtain a grant for the new credentials.
The kernel checks the grant and broker generation before collecting the
snapshot and again before copying it out. Grant revocation, policy changes
and broker closure deny subsequent requests.

The snapshot includes the running kernel release and available build ID,
boot integrity, Secure Boot, the signed and locked host-root mapping, lockdown,
module signature enforcement, module signature results, kernel taint,
TPM and measured-boot availability, and the configured IOMMU default.
The snapshot also includes the IOMMU registry state, interrupt remapping,
and VFIO no-IOMMU policy when available. ``IRREVIA_REPORT_UNCONFINED_DMA``
latches when a successful kernel DMA API mapping or allocation exposes
RAM through the unrestricted direct path. It stays set until reboot.
Reserved identity ranges inside a paging domain, such as RMRRs, remain
constrained and leave the flag clear. An unset flag means Linux has
recorded no such operation. DMA outside the kernel's DMA API may go
unobserved. The former group and assignment fields are zeroed and marked
with ``IRREVIA_REPORT_DMA_INCOMPLETE``.

The process section contains the caller's exec-time image digest, sticky ptrace
state, executable-memory restrictions and a bounded list of same-account
processes visible in the caller's PID namespace. Each process record's
identifier is valid within the returned snapshot. A numeric PID is
informational and does not name a kernel object for further queries.

Version 2 reports whether IPE is enforcing an active policy and whether
IPE policy updates are locked. These fields do not describe the contents
of the active policy. ``enrollment_perf_gate`` describes the enrollment
profile's restriction on userspace perf opens. Other kernel policies can
also restrict perf opens. ``livepatch_active`` covers enabled and
transitioning patches and returns unknown while the livepatch registry is
busy. Unsupported facilities are reported separately.

``IRREVIA_REPORT_CALLER_OBSERVED`` is sticky across exec and fork. It
records completed ptrace links, successful foreign ``pidfd_getfd`` calls,
cross-process ``process_vm_readv`` and ``process_vm_writev`` transfers,
and accesses through procfs, including memory, environment, auxiliary
vector, command line and wait-channel data. In the enrollment profile,
admission to a sensitive persistent procfs handle can also record
an observation. A failed one-shot transfer that exposes no data adds no
observation evidence.

The snapshot has capture start and end timestamps. Unknown, unsupported,
disabled and enabled states have separate values. Process and module
records have independent truncation flags. Each real UID can collect one
snapshot at a time. A caller can retry after ``EAGAIN``. The last grant
check can return ``ESTALE`` if the broker changes the grant during capture.
This interface supports a single bounded read per request.

Process and device inventory
----------------------------

An enrolled application with a live ``IRREVIA_PERMISSION_INTEGRITY_REPORT``
grant can issue ``IRREVIA_INTEGRITY_INVENTORY`` on the same read-only device.
Use a ``struct irrevia_integrity_inventory_v1`` with ``version`` set to
``IRREVIA_INVENTORY_VERSION`` and ``flags`` set to zero. The ioctl returns an
output snapshot through the supplied buffer. A plain ``read(2)`` on the
descriptor returns ``EINVAL``. An inventory ioctl without enrollment, a live
grant, or the opener's process and credentials returns ``EACCES`` when the
enrollment profile is enabled.

The snapshot lists up to 128 thread groups visible in the caller's PID
namespace that match its user namespace, real UID and effective UID. Each
record contains the PID, the task's display label (``comm``), and the SHA-384
of its exec-time image when the kernel has that evidence. The corresponding
image flag marks when the digest is available. A process can change its
display label. The exec-time digest identifies the measured image.

The USB inventory lists up to 64 enumerated devices with their bus and
address, vendor and product IDs, device version, and device class codes.
It excludes controller root hubs. The input inventory lists up to 64
registered devices, including virtual input devices. Each record contains
the input bus type, vendor and product IDs, device version and a supported
event-type mask. The ABI exports device metadata and capability types and
excludes USB strings, serial numbers and input events.

The FireWire inventory lists registered controllers and connected remote
nodes. It reports the controller and bus node identifiers and vendor and
model IDs when present in the configuration ROM. The OHCI controller row
reports the driver's unfiltered remote DMA setting. A filtered configuration
can still allow node-specific physical DMA.

The Thunderbolt and USB4 inventory lists the active domains and their
security modes: none, user authorization, secure connect, DisplayPort only,
USB only, or PCIe tunneling disabled. It identifies the firmware or kernel
connection manager when the active host router is available. The
``iommu_dma_protection`` field is the same domain-level indication the
Thunderbolt driver exposes in sysfs. For PCI hosts the driver derives it
from a firmware-marked external-facing port with pre-boot IOMMU protection
capability in the host interface's PCI hierarchy. A positive indication
also supplies the firmware pre-boot DMA field. Other firmware settings
remain unknown through this interface.

``IRREVIA_INVENTORY_UNCONFINED_DMA`` reports the same boot-lifetime
observation as the integrity report. The former external PCI domain counts
are zeroed and marked with ``IRREVIA_INVENTORY_EXTERNAL_DMA_INCOMPLETE``.
The Thunderbolt driver indication still describes domain-level support.
Physical port-to-device associations depend on the platform firmware and
hardware topology.

The availability fields distinguish an operational collector, a disabled
USB core, an omitted subsystem and an unavailable registry. A supported
collector can return an empty list. Truncation flags indicate the output and
scan limits. Incomplete flags can indicate a process credential change
during capture, a busy registry or device lock, or unavailable DMA counts.
Timestamps delimit the snapshot. A flag marks captures that took longer than
one second. Each query uses the same broker generation checks and per-UID
concurrency limit as the integrity report.

For example, a client in the signed test guest recorded the following
results. The successful ioctl returned binary records which the client
displayed as text::

    read(fd, buf, 1) = -1 EINVAL (Invalid argument)
    ioctl(INVENTORY) before enrollment = -1 EACCES (Permission denied)
    ioctl(INVENTORY) after enrollment + report grant = 0
    Same-account processes: 2
      PID 84  testapp  image SHA-384: available
      PID 85  inv-peer  image SHA-384: available
    USB devices: 1
      001:002  0627:0001  class=0x00
    Input devices: 4
    FireWire: available, 0 controllers, 0 remote nodes
    Thunderbolt: available, 0 domains

Process enrollment
------------------

The same device accepts ``IRREVIA_INTEGRITY_ENROLL`` when
``CONFIG_SECURITY_IRREVIA_PROCESS_ENROLLMENT`` is enabled. The application
submits version 1 with zero flags. The kernel queues the request to the
authenticated broker. The broker polls its existing descriptor, reads the
request with ``IRREVIA_BROKER_NEXT_ENROLLMENT`` and answers with
``IRREVIA_BROKER_ENROLLMENT_VERDICT``. The request identifies a live
process, its app instance, its exec-time image digest and its policy
generation. The reply names the request ID and policy generation.

The kernel admits at most one pending request per real UID and at most 32
across the system. It waits up to five seconds for the broker. The final
check verifies the broker, its generation, the credentials, executable and
app-instance generation before it commits protection. A denial, stale
reply, interrupted wait or timeout leaves the process unenrolled.

Enrollment requires active Boot Integrity. The first enrollment must
come from a single-threaded process with no live child, active foreign
inspection, shared address space or shared descriptor table. Debugger
attachment and recorded inspection deny enrollment. Successful
enrollment is irreversible across thread creation, fork and exec. A
separate live report grant authorizes report reads. Revoking that grant
leaves protection active.

The guard covers ptrace, cross-process memory access, pidfd descriptor
receipt, protected procfs entries and core dump delivery. The kernel checks
transferred procfs descriptors on receipt and checks open descriptors
again at access time. The enrollment profile
requires uprobes to be disabled. When Boot Integrity and the enrollment
LSM are active, userspace perf event opens are rejected from early boot
so CPU-wide sampling and pre-existing event descriptors cannot observe an
enrolled process. Kernel-owned instrumentation is within the trusted
kernel boundary. Ordinary permissions still govern the process's
explicit sharing of data.
