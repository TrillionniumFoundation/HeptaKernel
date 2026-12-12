# Pinned Linux scalar I/O comparisons

The scalar `read`/`write` error-order matrix and the complete positional
`pread64`/`pwrite64` matrix can now run their Linux side on the existing pinned
Linux 7.3.4 image. The HIA code, expected errno values, full-state comparisons,
protected-memory checks and compiled incorrect implementations are unchanged.
Full Linux acceptance remains **HOLD**.

## Why the reference is explicit

At source revision `6db8ac0eca7f255b3e35a2e5c194bd710a8cd407`, four GitHub
workflows failed in Linux comparisons after successfully building their HIA
objects. Their development-host kernel identified itself as
`Linux-7.0.0-1020-azure`. In the disputed cases, a numerical address outside the
declared four-level user range returned zero or `EINVAL` on that host where
the fixed Linux 7.3.4 profile requires `EFAULT`. The self-checking comparison
ELFs consequently also stopped at their own assertions.

Containers do not select their host kernel's virtual-address profile. These
campaigns now explicitly select the retained Linux VM and independently check
the kernel image/configuration, actual CPUID observations and `no5lvl` command
line. Both PC and Q35 execute every original matrix input. There is no retry
that accepts a different errno, removed boundary case or automatic switch to
a weaker comparison.

## Scalar observation transport

`tests/linux_reference/io_matrix_init.c` is a freestanding Linux userspace
collector, never linked into HeptaKernel. It receives only syscall inputs,
the initial 4 KiB user page and initial file bytes. No HIA result or expected
errno enters its input or code.

For every case it creates a fresh memfd, reopens the requested access mode
and append flag through `/proc/self/fd`, creates a shared-cursor alias and
performs the actual requested syscall. Its binary output retains the complete
input words, raw result, actual pointer/descriptor words, both cursors,
`F_GETFL`, file size, complete final file bytes and the filesystem type.
Sorted byte differences against the retained input reconstruct the entire
4 KiB user buffer without emitting thousands of identical pages.

`tests/linux_io_matrix_reference.py` rejects incomplete streams, changed
input words, malformed differences and an incorrect kernel/address profile.
Each original host campaign executes the HIA object and compares both Linux
boards with its unchanged native result and full-byte assertions. The pinned
collector reports `COMPLETE` only for completed observations; the enclosing
HIA comparison determines `PASS`.

The sequential error-order campaign retains all 76 historical cases and 32
additional inclusive-end/cursor-overflow cases. Its separate 432 ordinary
mapped-buffer comparisons still execute on the development host. The
positional campaign runs all 1,080 ordinary and 1,080 crossed-address/position
cases on both pinned boards, including high descriptor bits, access modes,
append behavior, negative offsets, zero counts and shared-cursor preservation.

The older canonical F_SETFD/exec wrapper now supports the same optional pinned
backend as the positional wrapper. It keeps all 37 prefix operations, every
descriptor observation, the original self-checking ELF, complete pre-exec
file snapshots, final file contents and successful process termination.

## Reproduce

First build the normal locked Core, kernel, syscall, borrowed-view, subview
and disjoint-view compiler profiles using [the build guide](build.md). Then
prepare the retained Linux image and explicitly select both emulator paths:

```sh
python3 -I -S -B tools/prepare_linux_shmem_reference.py --output build/pinned-linux-shmem
export HEPTAKERNEL_LINUX_REFERENCE_BUILD="$PWD/build/pinned-linux-shmem"
export HEPTAKERNEL_LINUX_REFERENCE_QEMU=/absolute/path/to/qemu-system-x86_64
export HEPTAKERNEL_LINUX_REFERENCE_QEMU_BINARY=/absolute/path/to/actual/qemu-system-x86_64

make test-vfs-exec-io-syscalls test-vfs-exec-pio-syscalls \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
```

The guest targets retain the compiler/emulator arguments documented in their
existing contracts:

```sh
make test-guest-native-vfs-exec-io-syscalls \
     test-guest-native-vfs-exec-io-v2-syscalls \
     test-guest-native-vfs-exec-pio-syscalls \
     test-guest-native-vfs-exec-open-pio-syscalls \
     test-guest-native-linux-vfs-io \
     test-guest-native-vfs-unified-replace
```

All three reference variables must be nonempty absolute paths. Partial or
invalid configuration fails; with all three absent, the original direct-host
backend remains selected. Output directories must be fresh for each campaign.

The four repaired workflows are `native-vfs-exec-io-syscalls.yml`,
`native-vfs-exec-pio-syscalls.yml`, `native-linux-vfs-io.yml` and
`native-vfs-unified-replace.yml`. They validate the retained reference before
running the unchanged test targets and upload its `.config` with the other
artifacts. Their retained-reference archive and lock are included in path
triggers. This extends the two workflows that already selected this backend.

## Retained local qualification

The [complete local capsule](../validation/pinned-linux-io-matrix-20261211/)
retains original reports, source snapshots, native objects, guest images,
raw observations, QEMU output and the executed Make transcript, with a
SHA-256 inventory and read-back-verified archive parts.

| Campaign | Observed result |
| --- | --- |
| Sequential native host | 4,735 comparisons, 36 protected-memory checks, 20 compiled controls |
| Sequential Linux references | 432 ordinary host calls; 108 error-order cases on each pinned board |
| Positional native host | 6,447 comparisons, 3,752 independent model calls, 18 protected-memory checks, 13 compiled controls |
| Positional Linux references | 2,160 original cases on each pinned board, 4,320 actual Linux calls |
| Six original HIA guest suites | 82 PC/Q35 executions, 1,056 positive raw captures; all original refusals and controls pass |
| Canonical exec references | Seven unchanged programs on both pinned boards, 518 prefix calls |

These results qualify the declared bounded comparison paths. They do not
establish general faultable copying, arbitrary host-kernel equivalence,
complete syscall semantics or any of the whole-Linux acceptance gates.
Local results and subsequent GitHub workflow conclusions remain separate
evidence.
