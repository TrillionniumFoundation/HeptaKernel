# Native execution-pin read/write after actual file exec

## Historical compatibility gaps and qualified v2

A subsequent [numerical-address and cursor-order audit](native-vfs-io-error-order-audit.md)
records 24 discrepancies in 76 actual Linux comparisons for this unchanged
source. A canonical unmapped buffer combined with a positive shared-cursor
overflow returns EFAULT before Linux's EINVAL; zero-length calls in the reserved
top user page are admitted where Linux returns EFAULT. These are return-value
compatibility gaps; all observed refusal paths preserved user/state bytes.
The earlier host/guest results below retain their original limited input scope.
The subsequent [qualified v2 repair](native-vfs-exec-io-v2-syscalls.md)
corrects both gaps and includes new host, actual-exec guest, and inherited
positional-owner qualification. The old source and evidence described below
remain an exact historical checkpoint; their counts are not reassigned to v2.

## Completed bounded guest campaign

The previously host-qualified `src/x86_vfs_exec_io_syscalls.hepta` now executes
after an actual file-backed `execve` through the native raw SYSCALL capture and
selected-frame return path. The complete campaign passes on QEMU PC and Q35.
The HIA implementation and its 59,091-byte machine text are unchanged from
the original host qualification.

This closes the missing guest composition for this bounded entry. It retains
an exclusively owned 9024-byte state, eight descriptors, two RAM inodes and one
already mapped 4096-byte user window. Assembly still transports the outer ABI
and observes results. General faultable copying, concurrent processes, SMP,
arbitrary namespace/exec and native openat composition remain separate work.
Full Linux acceptance remains **HOLD**.

## Corrected fixture contract

The old failed run stopped before the first new I/O call because the compact
post-exec program moved its stack canary. The pre-exec workload owns address
`0x601ff8`; the published compact ELF owns `0x601fa0`, below its argument
scratch. The isolated capture fixture now checks the correct address for each
phase against the same exact canary value. No comparison is skipped and the
production raw-capture unsupported-combination guard is unchanged.

A new corrupted post-exec canary control executes real CPL3 entry on both
boards. It must stop before saved-frame admission and dispatch. Its native I/O
stream must be empty. This establishes that correcting the address did not
remove the guard that detected the original fixture mismatch.

## Executed evidence

| Campaign | Observed result |
| --- | --- |
| Two normal PC/Q35 guests | 142 actual raw captures, 26 native I/O calls: 14 reads and 12 writes |
| Two canary controls | Exact refusal before dispatch, zero native I/O calls |
| Four malformed-pin/active-writer cases | Exact EIO refusals with state and user memory preserved |
| Two compiled incorrect HIA implementations, four PC/Q35 runs | Missing pin or writer admission detected by the independent observer |
| Executable publication | All 12 guest runs publish an actual file-backed executable |
| Same ELF on host Linux 6.18.64 | 37 setup syscalls, actual exec, program assertions and final file bytes match; exit zero |
| Fresh native host repetition | 3,195 complete state/user cases, 30 protected-memory calls, 11 compiled controls, 432 Linux I/O comparisons pass |

Every observed native I/O call compares all 128 saved-input bytes, all 4096
user bytes, and the complete 9024-byte canonical state before and after.
All 32 execution-pin bytes remain unchanged. The original register capture,
selected return frame, executable publication and linked HIA instruction bytes
are independently checked. Successful reads from the active executable and
writes to the other inode both execute through the new entry.

An active writable OFD pointing to the pinned executable remains an inconsistent
internal state in this profile and returns EIO. This is not a Linux ETXTBSY
comparison. The 432 host I/O comparisons use an inactive pin; the actual-exec
guest campaign supplies the additional active-pin evidence. These are different
scopes and their test counts are not a measure of complete syscall coverage.

## Retained originals and reproduction

The complete receipt is
`validation/native-vfs-exec-io-guest-20261208/report.json.gz`. Decompression
reproduces the original report SHA-256
`3d7e15b2e8ed014e523a845d157aa7095a3ecc0c5622a4709d7b697b7af7f2e6`.
The UTC suffix identifies the run; it occurred on December 7 in America/New_York.
`originals.tar.xz` retains 433 files, including 166 source inputs, exact fixture
derivations, compiled objects, complete linked images, raw observation streams,
CPU traces and Linux receipts. `MANIFEST.json` and `custody.json` bind those
bytes. The fresh host run is retained separately as `host-rerun-report.json.gz`
and `host-rerun-originals.tar.xz`.

The earlier failed attempt remains unchanged in
`validation/native-vfs-exec-io-host-20261207/`; its zero guest qualification
was not relabeled. See [the historical host-only evidence](native-vfs-exec-io-host.md)
for that checkpoint's boundary and failure.

```sh
make test-vfs-exec-io-syscalls test-guest-native-vfs-exec-io-syscalls \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler \
  QEMU=/absolute/path/to/qemu-system-x86_64
```

When the emulator uses a launcher script, set `QEMU_BINARY` to the actual
emulator ELF as well. The Make fragment is
`tools/vfs_native_exec_io_syscalls.mk`; the dedicated workflow is
`.github/workflows/native-vfs-exec-io-syscalls.yml`. It reproduces the three
locked compilers from their pinned sources and runs the host and guest
campaigns. A workflow definition alone is not a remote CI pass.
