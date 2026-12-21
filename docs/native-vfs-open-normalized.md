# Native normalized-path open owner

This increment adds an explicitly selected native HIA open owner for the existing
resident VFS namespace. It preserves the public three-view ABI and can replace the
open object inside an admitted ordinary VFS graph. The existing open provider and
its frozen qualification remain unchanged. This is a bounded native integration;
it does not qualify a guest boot or complete Linux pathname resolution.

## Behavior

The namespace still contains two validated regular-file entries. Their names and
inode mappings are read from the request, rather than hardcoded in the resolver.

| Request, assuming a resident regular file named alpha | Result |
| --- | --- |
| alpha, /alpha, //alpha, ////alpha | Open the same inode |
| alpha/, alpha//, alpha/child | ENOTDIR |
| missing, missing/, missing/child | ENOENT when the first component is absent |
| alpha with O_DIRECTORY | ENOTDIR |
| missing with O_DIRECTORY | ENOENT |
| O_CREAT combined with O_DIRECTORY within the declared flag profile | EINVAL before pathname, namespace, state or descriptor allocation |
| O_CREAT without O_DIRECTORY | EOPNOTSUPP; creation remains unsupported |
| /, ////, . or .. | EOPNOTSUPP; directory traversal remains unsupported |

The existing 63-byte pathname limit and fixed 4096-byte user window are retained.
Absolute paths ignore dirfd. Relative paths require the low 32 bits of AT_FDCWD.
Flags use their low 32 bits. The owner accepts the full-width syscall number 257
and validates the full-width pathname pointer. The surrounding VFS router retains
its existing syscall-number normalization.

Malformed view lengths and an unsupported syscall number are rejected before
the new flag-combination check. O_CREAT combined with O_DIRECTORY can return
EINVAL without dereferencing namespace, user or canonical state after their
declared view lengths pass. All other inputs preserve the existing allocation,
canonical-state, namespace, executable-pin and truncation checks.

The Linux sources used to establish the pathname and flag rules are the pinned
[fs/namei.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/namei.c)
and [fs/open.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/open.c).
The differential test records the kernel actually executed on the host and does
not claim execution of that pinned source revision.

### Flag-profile boundary

Linux differential claims are limited to the declared low-32-bit flag mask
591363 (0x90603: access mode, O_TRUNC, O_APPEND, O_CLOEXEC and O_DIRECTORY),
plus the explicit negative controls for O_CREAT, within the supported resident
namespace. O_PATH and O_TMPFILE creation are unsupported.

In the pinned Linux source, legacy open/openat first call build_open_how, which
removes O_CREAT and the tmpfile bit when O_PATH is present, before
build_open_flags checks O_CREAT combined with O_DIRECTORY. The native owner
checks that raw combination before rejecting unsupported flag bits. Its EINVAL
outside the declared profile therefore does not establish Linux-equivalent
error precedence. For example, O_PATH | O_CREAT | O_DIRECTORY produces ENOTDIR
for a regular file and EFAULT for an invalid pathname pointer on the recorded
Linux host, while this owner returns EINVAL for both.

The retained [70-pair boundary evidence](../validation/native-vfs-open-normalized-20261221/flag-boundary/identity.json)
records 70 actual native-owner calls and 70 raw host-Linux openat calls, and binds
the exact pinned fs/open.c file. It is a scope check, with no guest execution or
execution of the pinned Linux kernel. These unsupported combinations do not
extend the provider's admitted flag profile.

## Source and selection identity

The deterministic author reads the complete frozen predecessor, verifies its
SHA-256, changes the entry preflight and resolver, and preserves 24 helper
functions verbatim. The generated ABI manifest binds both the complete Core
source and its linked-profile adaptation. No existing source hash check is
relaxed.

The graph builder compiles the old and new open owners twice with the qualified
views compiler and compares their complete native ABI records. It requires
exactly one donor object to equal the freshly compiled old object. Every donor
object is rehashed. Only that open object is replaced; the complete graph passes
the original native prelink gate and sealed-input linker again. Source, ABI,
compiler, donor report and object identities are recorded and reread.

Accepted donor layouts are an ordinary VFS build report, a report containing
ordinary_graph, and a focused graph report containing object_inputs plus graph.
The files named by the report must still exist and match. A report alone cannot
substitute for its actual objects.

## Reproduction

Use new output directories for each run. The builder and test refuse to overwrite
an existing output directory. Set TMPDIR to a private writable directory when the
host temporary directory is constrained.

    python3 -I -S -B tools/author_x86_vfs_open_normalized.py --check
    python3 -I -S -B tests/test_vfs_open_normalized_contract.py

    python3 -I -S -B tests/vfs_open_normalized_build_support.py \
      --core-compiler /qualified/core/native-compiler \
      --views-compiler-dir /qualified/views-compiler \
      --donor-report /verified/ordinary-graph/report.json \
      --output /new/normalized-graph

    python3 -I -S -B tests/test_vfs_open_normalized.py \
      --core-compiler /qualified/core/native-compiler \
      --build-report /new/normalized-graph/report.json \
      --output /new/normalized-execution

The Makefile fragment exposes test-vfs-open-normalized-contract,
build-vfs-open-normalized and test-vfs-open-normalized. Selection requires an
explicit build invocation and does not change the default runtime.

## What the native test establishes

The test executes the newly compiled Core owner, the owner exported by the full
linked graph, and that graph's native_linux_vfs_dispatch router. An independent
object model predicts the complete canonical result before execution. The
campaign compares every byte of all three roots and their exterior canaries,
retains compressed complete-root traces, and verifies the loaded native text.

The fixtures cover repeated leading slashes, suffixes on a regular file, a
missing first component, O_DIRECTORY, O_CREAT combinations, full and available
descriptor tables, executable pins, inode-generation limits, dynamic namespace
names, page boundaries and full-width syscall numbers. Retained namespace and
canonical checks are compared with a freshly compiled predecessor. Separate
integration calls exercise the existing legacy-open adapter and read bytes
through an unchanged I/O owner after normalized open publishes its descriptor.

Four deliberately wrong native implementations must compile, return normally
and disagree with the expected result. A protected-memory worker admits only
the first 48 request bytes and makes namespace, user and canonical storage
unreadable; the invalid flag combination must still return EINVAL. A private
Linux worker compares raw openat results and file contents, including bad
pathname pointers and an exhausted descriptor table for the flag-combination
precedence.

The offline CI job checks deterministic sources and rejection of tampered source,
ABI and donor identities. It records zero native calls. Native results are
reported only by the executable harness with actual qualified compilers and
donor objects.

## Remaining boundaries

This provider adds no directory inode, mount lookup, symlink following, pathname
creation, permission model or general path traversal. It does not extend the
usercopy or address-space model. Preserving the public ABI does not transfer
guest execution credit from the previous graph. A default runtime selection and
guest qualification require their own explicit integration and tests.
