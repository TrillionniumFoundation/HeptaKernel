# Native O_TRUNC with canonical shared inodes and actual CPL3

`openat(257)` now accepts `O_TRUNC` for the two existing regular files in the
bounded namespace. The real guest path composes native HIA pathname admission,
FD/OFD allocation, the unchanged descriptor-install primitive and the unchanged
RAM-file truncate primitive. A native owner validates both complete staged
results before publishing the new descriptor and the canonical inode change.

This closes a concrete integration gap: the earlier standalone truncate
primitive and `ftruncate` syscall did not make truncation available during
`openat`, and opening previously resolved the name before detecting a full FD
table. Full Linux acceptance remains `HOLD`.

## Observable behavior and Linux ordering

`O_RDONLY | O_TRUNC` succeeds on an admitted writable regular file in the Linux
reference environment. The new descriptor remains read-only, so a subsequent
`ftruncate` through it returns `EINVAL`. Its ability to truncate at open time
is separate from its resulting access mode. `O_WRONLY` and `O_RDWR` also work,
with optional `O_APPEND` and `O_CLOEXEC`. `O_TRUNC` is consumed during opening
and does not persist in OFD status flags.

Existing dup aliases and independently opened descriptions retain every cursor,
including `INT64_MAX`. The new description starts at offset zero. Truncating a
nonempty inode clears its former logical bytes, changes its size to zero and
advances its canonical inode epoch once. A file that is already empty keeps
its inode epoch and bytes unchanged, including at the maximum epoch. All prior
FD/OFD records remain byte-identical. Append writes through the new description
start at the subsequently current EOF; positional writes retain the existing
Linux append behavior without changing the OFD cursor.

The syscall transport now follows three native checks in order:

1. Admit the copied pathname's pointer, terminating NUL and nonempty name.
2. Preflight descriptor and OFD capacity without allocating or changing state.
3. Resolve the admitted pathname and flags, then prepare and commit the open.

The independent raw Linux oracle uses a genuine eight-slot FD window with
`RLIMIT_NOFILE`, holding unused lower descriptors. It verifies that full
capacity returns `EMFILE` for both existing and missing nonempty names. Invalid
and null pointers return `EFAULT`, and an empty pathname returns `ENOENT`,
before the FD-capacity error. Failed opens leave the canonical files and all
existing cursors unchanged. These are observed Linux effects, not assumptions
about transactional POSIX behavior.

The profile retains its explicit policy limits: a copied 4 KiB admitted user
page, a 64-byte pathname scan, two flat names, access modes 0..2, eight
FDs/OFDs and 4096 backing bytes per inode. Access mode 3, `O_CREAT`, `O_EXCL`,
general directories, credentials/DAC, symlinks and mount traversal remain
outside the admitted interface. Linux accepts some excluded combinations;
those are not presented as complete Linux support. The original unsupported
flag fixture now uses `O_EXCL`, replacing its obsolete `O_TRUNC` refusal case.

## Compound publication and stale work

The canonical state remains 8992 bytes: 256 descriptor-table bytes, 128 flag
sidecar bytes, eight 48-byte OFDs and two 4112-byte inode records. Internal
prepare operation 11 captures the lowest free descriptor, its generation,
new OFD identity, inode epoch, access/append mode and CLOEXEC state. Operation
12 is the capacity-only preflight, with all unused arguments required to be
zero. Neither operation publishes canonical state.

The compound commit is phase 6 with an exact 4600-byte request and at least
4216 reply bytes:

| Request region | Purpose |
| --- | --- |
| 0..47 | Original open request with compound commit phase |
| 48..87 | Native descriptor-install reply |
| 88..343 | Complete staged descriptor table |
| 344..439 | Captured owner plan |
| 440..4559 | Complete staged RAM-file header and 4096 data bytes |
| 4560..4591 | Native RAM truncate reply |
| 4592..4599 | Original inode size before primitive execution |

The owner recomputes the allocation and inode plan from current canonical
state, compares all 96 captured plan bytes, validates the complete descriptor
stage, validates both native replies, and compares all 4096 staged backing
bytes against the expected zeroed logical region and unchanged tail. Only
after those checks does it publish the inode and fresh FD/OFD. Any malformed,
stale, or corrupted stage returns `EIO` with the canonical state unchanged.
The existing exclusive-owner contract is retained; this is not an SMP or
fault-rollback publication guarantee.

A changed inode epoch invalidates prepared read, write, pread and pwrite work
for the same inode. Opening an already empty inode does not invalidate work
solely by changing its inode epoch. Prepared compound opens reject same-inode
writes/truncation, allocation-slot reuse, descriptor-table changes and replay.
They continue to accept unrelated inode writes, old-description cursor
movement and same-size truncation when their captured dependencies are still
valid. Epoch and allocation-generation exhaustion refuse before publication.

## Verification

The independent native object graph covers **4962 checks**: 531 mixed
operations, 187 boundary/epoch checks, 20 pathname/allocation-order checks,
20 stale-work checks, 4201 corrupt-stage/shape checks and three protected-memory
cases. Protected requests are read-only; failed commits have read-only
canonical state; opening an already empty inode has read-only inode pages.
Six separately compiled mutation controls must fail, including omitted inode
publication, omitted FD publication, omitted zero stores, wrong fresh-open
reference identity, ignored captured plan, and refused `O_TRUNC` flags.

A separate Linux experiment performs **368 mixed raw-syscall operations**,
including 66 truncating opens, plus six explicit full-FD-window ordering
checks. Every step compares all live cursors, descriptor flags, persistent
access/append flags and both files' logical bytes. No results in this campaign
are synthesized or policy-excluded.

The real CPL3 client executes **89 genuine syscalls**, including 17 `openat`
requests with `O_TRUNC`. All 89 calls match an independent Linux process using
the same eight-slot descriptor window. The client mixes read-only truncation,
append, full-width cursors, dup aliases, independent opens, `ftruncate`,
`dup2`/`dup3`, close/reuse and both positional I/O forms. It checks the preserved
registers, stack and returned payloads on every syscall. Every negative return
also compares all 8992 canonical bytes and the complete user page to their
pre-call snapshots.

Eleven images run on PC and Q35. The positive image, five compiled native
mutants and five transport controls account for **22 runs** with exact
markers, exit codes, admitted-frame counts, refusal counts and terminal CPL3
UD2 observations. The skipped-zero-publication mutant reaches the final user
observer and is rejected by the supervisor's complete canonical-state check.
Corrupted old size, FD stage and RAM tail fail before publication. Reordered
name/capacity checks fail at their precise Linux-order observations. A crash
or timeout is a test failure.

The primary profile uses native HIA syscall MSR setup and initial-user IRET,
and binds **35 complete native objects** after two reproducible empty-PATH
compilations, symbol renaming, linking and Multiboot wrapping. The older
initial-entry profile repeats the same 22 executions with 33 native objects.
The five preceding VFS campaigns are also rerun: **7070 native checks** and
**102 original PC/Q35 executions**. Reports, Linux histories, source/byte
identities, serial logs and CPU traces are retained under
`validation/native-guest-open-otrunc-20261205/`.

```sh
make test-guest-open-otrunc-native test-guest-open-otrunc-native-entry \
     HEPTA_COMPILER=/absolute/path/to/native-compiler \
     HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
     QEMU=/absolute/path/to/qemu-system-x86_64
```

The syscall transport and independent guest observers still contain assembly.
General process execution, scalable namespace ownership and SMP integration
retain their separate blockers.
