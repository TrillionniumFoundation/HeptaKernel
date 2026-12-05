# Native dup2/dup3 with canonical OFD lifetimes

The canonical inode/open-description owner now integrates x86-64 `dup2` (33)
and `dup3` (292). The existing native `vfs_fd_table_ops.hepta` performs the
staged FD table and generation-bound flags operation. New native owner logic
validates its complete result and then publishes the target descriptor while
updating the shared open-file-description reference graph. Actual CPL3
clients reach the composition through the existing syscall entry.

This closes a specific gap in the earlier FD-table primitive: it could replace
a descriptor but left the displaced open description's lifetime to its caller.
The shared owner now releases that reference and reclaims the description
when the last alias disappears. Inode contents and size survive descriptor
replacement and final OFD reclamation.

## Replacement semantics

Source and target FD arguments use their low 32 bits. `dup2` ignores the third
raw syscall argument. `dup3` narrows flags to 32 bits and permits zero or
`O_CLOEXEC`; invalid flags and equal narrowed FD numbers return `EINVAL`
before descriptor lookup. An invalid source or target returns `EBADF`.
A target may be vacant or occupied; the source must be live.

A successful replacement points the target at the source's existing OFD.
All aliases consequently share that OFD's cursor, access mode and append
setting. It does not create a new cursor or change the source cursor. Other
independent opens of the same inode retain their own cursors. Read-only
permissions remain read-only after replacement, including write and truncate
refusals through the new alias.

`dup2` clears the target's `FD_CLOEXEC`; `dup3` sets it exactly when requested.
The source descriptor's flags remain unchanged. The target FD generation and
its sidecar generation advance together once. If the target already aliases
the source OFD, its FD generation and flags still follow those rules, while
all OFD bytes remain unchanged: the number of references to that OFD did not
change.

`dup2(fd, fd)` validates the descriptor and then performs no canonical stores.
It preserves the existing CLOEXEC flag, FD generation, OFD generation and
cursor. This no-op also works at terminal internal generation values.
`dup3(fd, fd, flags)` returns `EINVAL` instead.

When distinct OFDs are involved, the source OFD gains one reference and the
old target OFD loses one. Each changed OFD reference count advances that OFD's
epoch once. A displaced OFD with surviving aliases retains its inode, cursor,
mode and append flag. Its remaining aliases keep operating on the old file.
If its reference count reaches zero, all OFD fields except the incremented
epoch become zero. A later independent open can reuse that OFD slot with a
new generation and fresh cursor, while the old inode data remain intact.

The admission checks reserve generation headroom before publication. A distinct
target FD at `UINT64_MAX - 1` or `UINT64_MAX` returns `EOVERFLOW`, matching the
existing primitive's reserved increment for a later close. Changing an OFD's
reference count at a terminal OFD epoch also returns `EOVERFLOW`. Replacing
one of two existing aliases does not change OFD metadata and does not consume
an OFD epoch. These are internal no-wrap policies, not claims about Linux
having the same generation counters.

## Prepare, validate, publish

The owner prepares both FD identities and both relevant OFD epochs. The
standalone native primitive then operates on a 384-byte copy containing eight
FD rows and eight sidecars. Before any canonical store, the owner recomputes
the plan, compares the full captured identity, checks all five native reply
words, and compares every staged FD/sidecar word against the exact expected
transition. Corrupted source fields, unrelated rows, reserved words, or the
unused tail are rejected.

Publication copies only the target's 32-byte FD row and 16-byte sidecar. The
owner adjusts OFD references only when the target previously referred to a
different object. It leaves all inode bytes read-only throughout this operation.
The same-OFD case also leaves the entire OFD area read-only; the self-dup2 case
leaves the entire canonical state read-only.

A prepared I/O transaction for a replaced target becomes stale because its FD
generation changed. Adding or removing an OFD reference also changes the OFD
epoch, invalidating prepared operations on its other aliases under the existing
owner contract. A distinct target already aliasing the source does not change
that OFD epoch: prepared I/O on the source remains valid, while a plan on the
replaced target is stale. Unrelated OFD I/O remains valid.

Prepared replacement rejects source or target seek, source/target close and
reuse, repeated publication, or any change to the captured FD-table snapshot.
An unrelated OFD seek remains acceptable. A same-inode truncate also remains
acceptable when FD/OFD identity is unchanged; replacement does not depend on
the inode's data or size. The complete staged FD table deliberately rejects
unrelated FD-table mutations as stale rather than applying a partially stale
snapshot.

The canonical region still has one exclusive owner throughout the call.
Request, reply, staged state and canonical state must be live and disjoint.
Stores are sequential. SMP locking, process-owned FD tables and recovery from
a fault during final stores remain separate integration requirements.

## Native ABI

Prepare uses phase 0, a 48-byte request, a reply of at least 96 bytes, and the
unchanged 8992-byte canonical state.

| Request offset | Meaning |
| --- | --- |
| 0 | Phase 0 |
| 8 | Operation 9 for dup2 or 10 for dup3 |
| 16 | Raw source FD |
| 24 | Raw target FD |
| 32 | Raw flags; ignored for dup2 |
| 40 | Reserved, zero |

The 96-byte plan consists of twelve u64 words:

| Plan word | Meaning |
| --- | --- |
| 0, 1 | Status and signed errno |
| 2 | Successful target FD |
| 3, 4 | Source FD and its generation |
| 5, 6 | Source OFD object and epoch |
| 7, 8 | Target FD and its original generation |
| 9, 10 | Old target OFD object and epoch; zero when vacant |
| 11 | Resulting target CLOEXEC flag |

The unchanged standalone primitive receives its 48-byte request
`(33 or 292, raw source, raw target, raw flags, source FD generation,
target FD generation)` and a 384-byte staged table.

Commit uses phase 5, a 568-byte request, a reply of at least 96 bytes, and the
same canonical state:

| Commit byte range | Meaning |
| --- | --- |
| 0–47 | Original request with phase changed to 5 |
| 48–143 | Captured owner plan |
| 144–183 | Native primitive's 40-byte reply |
| 184–567 | Native primitive's complete resulting FD/sidecar table |

Success returns zero status/errno and the target FD in reply word 2; remaining
reply words are zero. A malformed or stale commit returns structural status 2
and `EIO`, preserving canonical state. The transport returns `-EIO` to the
client. A reply shorter than 96 bytes returns status 1 without writing it.
Normal Linux-style errors are returned during preparation before staging.

## Independent native and Linux checks

The native campaign executes **2310 checks**: 580 mixed graph operations,
1270 fd/flag/alias/generation combinations, 32 stale-plan cases, 423 malformed
or corrupted cases, and five protected-memory cases. It compares the full
8992-byte result to an independent tuple graph that derives reference counts
from its actual FD edges. It checks canonical inode bytes remain identical.
All 384 staged descriptor bytes are individually corrupted and rejected.

Six separately compiled mutants must fail: omitted source reference,
omitted displaced-target release, retained cursor after final release,
incorrect OFD changes for an existing alias, ignored captured plan, and
omitted target sidecar flags. Their machine-object identities are retained.
Protected pages establish no state stores for self-dup2 and malformed commits,
no inode writes during replacements, and no OFD writes when replacing an
existing alias.

A separate Linux experiment executes **331 mixed raw-syscall operations**,
including **164 dup2/dup3 calls**. It holds unused lower descriptors and sets a
private `RLIMIT_NOFILE` boundary, leaving exactly eight real Linux FD slots.
This permits direct comparison of actual lowest-free allocations, full-table
`EMFILE`, and out-of-range replacement targets. No operation is synthesized or
excluded. Every step checks all live FD flags, shared/independent cursors,
access/append flags and both files' logical data.

## Actual CPL3 execution

The client executes **85 genuine syscalls**, including **19 dup2/dup3 calls**,
interleaved with `openat`, `dup`, `close`, `fcntl`, `lseek`, `ftruncate`, and all
four existing I/O forms. A separate Linux process uses the same eight-slot
private FD window and matches all 85 calls with no exclusions. The scenario
covers surviving old aliases, both OFD reclamation/reuse paths, self-dup2,
same-object replacement, CLOEXEC propagation, high register halves, invalid
flag precedence, read-only cloning, and file data after the last old alias
is closed.

Eight images execute on both PC and Q35. The original image and five compiled
native mutants are paired with two transport controls that corrupt the old
target OFD epoch or the staged unused tail. All **16 runs** require exact
exits, markers, admitted-frame counts and refusal counts. The client checks
all preserved general registers and its stack on every return. Reads check
payload and the complete unused output tail. Each negative return compares
all canonical bytes and the complete user page with their pre-call snapshots.

The incorrect same-object-epoch mutant reaches the final client UD2 and is
rejected by the supervisor's comparison of all canonical bytes to the graph
model. Other controls terminate at the exact client failure UD2. A crash or
timeout is a failure. Native syscall MSR setup and initial-user IRET are enabled
in the primary profile, which binds **35 complete native HIA objects** per
image after two reproducible empty-PATH compilations, symbol renaming, linking
and Multiboot wrapping.

The four preceding owner campaigns remain required: **4713 native checks** and
**86 original PC/Q35 guest runs**. The ordinary replacement target also runs
the same 16 controls using the older initial-entry profile. Source and compiler
identities, native and guest reports, Linux histories, logs and CPU traces are
retained under `validation/native-guest-open-replace-20261205/`.

```sh
make test-guest-open-replace-native test-guest-open-replace-native-entry \
     HEPTA_COMPILER=/absolute/path/to/native-compiler \
     HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
     QEMU=/absolute/path/to/qemu-system-x86_64
```

The bounded profile still has two inodes, eight FDs, eight OFDs and 4096 bytes
per inode. Explicit assembly remains in SYSCALL/SYSRET transport and independent
observation. This integration adds canonical descriptor replacement and OFD
reclamation; full Linux acceptance remains `HOLD`.
