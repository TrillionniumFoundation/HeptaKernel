# Native open-existing namespace and dynamic open file descriptions

`make test-guest-open-native test-guest-open` exercises a bounded native HIA
filesystem owner through actual x86-64 CPL3 `SYSCALL` / `SYSRETQ`. Independent
opens of one inode have independent cursors. A `dup` alias shares its open file
description (OFD), cursor and append flag. File bytes live once per inode; a
per-transaction staging buffer never becomes per-open backing storage.

The slice has two existing regular-file inodes, two immutable namespace
entries, eight descriptor slots, eight OFD slots and 4,096 bytes per inode.
Full Linux acceptance remains **HOLD**.

## Supported guest behavior

| Operation | Behavior |
| --- | --- |
| `openat(AT_FDCWD, name, flags, mode)` | Native exact namespace lookup; lowest free FD and OFD; new cursor zero |
| `openat(any_dirfd, /name, flags, mode)` | One leading slash selects the fixture root and ignores dirfd |
| `O_RDONLY`, `O_WRONLY`, `O_RDWR` | Per-open access checked on each I/O |
| `O_CLOEXEC` | Descriptor sidecar flag, visible through actual `fcntl(F_GETFD)` |
| `O_APPEND` | OFD flag shared by aliases; positive writes use current canonical EOF |
| `dup(fd)` | Lowest free FD, same OFD, exact reference increment, destination CLOEXEC clear |
| `close(fd)` | FD generation advances; sidecar clears; final reference retires the OFD without deleting inode data |
| `read` / `write` | Variable length 0..4,096, full user-span admission, EOF/partial results, native staging and publication |
| Unknown syscall | `ENOSYS` |

Linux `int` arguments are narrowed where appropriate. All user registers except
the documented RAX/RCX/R11 clobbers are preserved. The actual user observer
checks those registers, supplied arguments, R10, stack pointer and stack canary
after every syscall. Native stack and return-frame admission remain on the real
privilege path.

Unsupported flags, including `O_CREAT` and `O_EXCL`, return `EOPNOTSUPP`.
`O_TRUNC` now has compound inode and descriptor publication, including Linux
read-only truncation and name/allocation error ordering; see
[vfs-guest-open-otrunc.md](vfs-guest-open-otrunc.md).
Access mode 3 returns `EINVAL`. Relative paths with another dirfd, root-only
`/`, embedded/repeated slashes and `.` / `..` components return `EOPNOTSUPP`.
Empty and missing flat names return `ENOENT`. The terminating NUL must be in the
admitted user page; the scan is capped at 64 bytes. This slice has no general
path traversal, directories, permissions, symlinks, mountpoints, creation,
unlink or persistence.

The full requested data span must lie in the admitted user page, including for
EOF/partial results. Full RAM capacity returns `ENOSPC`. These are explicit
bounded policies rather than full Linux page-fault or pathname semantics.

## Canonical state and identities

One exact 8,992-byte state buffer owns all persistent filesystem state:

| Offset | Bytes | Contents |
| --- | ---: | --- |
| 0 | 256 | Eight FD rows: generation, OFD object ID, access, reserved zero |
| 256 | 128 | Eight sidecars: matching FD generation, CLOEXEC bit |
| 384 | 384 | Eight OFDs: generation, inode ID, cursor, access, append flag, references |
| 768 | 4,112 | Inode 1: generation, size, 4,096 canonical bytes |
| 4,880 | 4,112 | Inode 2 with the same layout |

An FD object ID is the OFD index plus one. An OFD inode ID selects one of the
two inodes. The separate immutable 96-byte namespace has two records containing
inode ID, name length and 32 padded name bytes. Native lookup validates both
records, including the last padding byte and duplicate names, before resolving
either entry. Different names may address one inode.

The owner validates every FD, sidecar and OFD before a transition. A live FD
must address a live OFD with the same access mask. Each OFD reference count must
match the exact number of FD rows addressing that OFD identity. Counting by
inode would incorrectly combine independent opens and is never used. Free
records keep their epoch and zero every other field; live records require a
positive epoch and references.

Open, dup and close advance the affected OFD epoch. Final close preserves that
incremented epoch while clearing the rest of the record. Reuse increments the
epoch again. FD generations and matching sidecar generations also advance on
installation/removal. Exhausted generations are refused instead of wrapping.

Positive read/write advances only the selected OFD generation/cursor. Positive
write also advances the inode generation and updates its size/data. Reads never
write inode storage. Zero length and EOF leave canonical state unchanged. Inode
bytes remain after all descriptors close.

## Native composition and publication

`vfs_open_existing_path.hepta` owns flag/path/namespace admission.
`vfs_open_owner.hepta` owns allocation, the FD/OFD graph, reference counts,
canonical inode publication and per-open cursor updates. Existing native
`vfs_fd_lifecycle`, `vfs_fd_duplicate_lowest`, `vfs_fd_final_close`,
`vfs_fd_route`, `vfs_fd_flags_sidecar` and `vfs_ram_file` execute unchanged. The
existing native user-range and bulk-copy subjects provide admission/staging.

| Owner phase | Request bytes | Second buffer | Purpose |
| --- | ---: | --- | --- |
| 0 | 48 | At least 96, or 4,216 for I/O | Global preflight, allocation/identity plan, transient RAM view |
| 1 | 344 | At least 96 | Validate original FD reply and every staged FD word; publish metadata |
| 2 | 8,392 | Exact requested user length | Validate identity, reply and all staged bytes; publish I/O |

The prefix contains six little-endian u64 values: phase, operation, argument,
access/count, append/reserved and CLOEXEC/reserved. Operations are open=0,
dup=1, close=2, read=3 and write=4. The 96-byte prepared plan stores status,
errno, result, FD, prior FD epoch, OFD identity, prior OFD epoch, inode identity,
access, append and two operation-specific fields. Metadata uses desired
CLOEXEC and prior references; I/O uses prior OFD cursor and prior inode epoch.

Metadata commit recomputes the plan from current canonical state, validates all
five reply words from the unchanged native FD subject, then validates all 32
words of the private FD table. Only the selected FD may differ, in the exact
expected way. Publication updates FD rows, sidecar and OFD; inode bytes remain
untouched.

I/O commit contains the plan at offset 48, a 4,120-byte staged flat RAM view at
144 and a 4,128-byte native RAM reply at 4,264. The transient view combines the
selected OFD generation/cursor with canonical inode size/data. Every operation
recreates it from canonical state.

Commit independently validates FD, OFD **and inode** epochs. A different open
can change the shared inode without changing the captured OFD. The native
campaign stages a read, writes an identical byte through another OFD, then
requires the stale read to refuse solely because the inode epoch changed.

Before the first canonical/user store, commit rederives amount, cursor, size,
generations and append position; validates the entire staged header and reply;
checks all 4,096 staged backing bytes; verifies read reply bytes; and compares
write bytes against the original admitted user input. Untouched tails stay
unchanged and sparse gaps must be zero. Unrelated cursors/inodes remain intact.

Append prepare selects canonical EOF and commit binds that position to current
inode size/epoch. An intervening publication invalidates the transaction. This
fixture provides exclusive ownership and masks interrupts throughout the
syscall path. The guarantee does not include SMP locking, asynchronous fault
rollback, blocking I/O or scheduler-backed processes. Native call buffers must
be disjoint and stable.

## Evidence

The reconstructed native gate executes **586 checks**: 104 path/catalog cases,
292 object-graph transitions, 178 corruption/exhaustion/refusal checks and 12
protected-memory observations. It composes original native FD/RAM subjects
with the owner and compares all 8,992 canonical bytes and user output against
an independent Python object graph.

Read-only and inaccessible mappings prove no inode stores during reads, no
input stores during writes, no user access during zero/EOF, unchanged state on
late metadata/I/O refusal, and immutable namespace lookup. Eight separately
compiled native mutants are rejected: missing user/data stores, skipped inode
epoch/reference checks, lost append, reset dup cursor, ignored name bytes and
lost CLOEXEC.

The guest has **77 real syscall sites**. It observes independent open cursors,
shared dup cursor/append, shared inode bytes across separate opens, CLOEXEC,
FD/OFD slot reuse at different indices, final-reference retirement, persistence
after all closes, permission refusal, lowest-slot allocation and full-table
`EMFILE`. Positive completion requires an exact hardware CPL3 UD2 and complete
canonical state matching the independent model. Every syscall error compares
all state bytes and the whole user page with pre-call snapshots.

Fourteen separately linked images execute on PC and Q35: one positive, seven
native mutations and six adapter/frame corruptions. All **28 runs** match exact
exit, admitted-frame count, unchanged-refusal count, final marker and hardware
CPL3 UD2 address. Each image retains complete unchanged `.text` from **29 native
objects** through renaming, ELF linking and Multiboot conversion. Every object
compiles twice with empty `PATH`; source/object/image/observer/log/trace hashes
are retained.

An isolated raw Linux x86-64 oracle reserves descriptors 0..31 and sets its own
limit to 40, so genuine kernel allocation/exhaustion matches the guest's eight
slots. A private temporary directory maps the fixture namespace. It checks
**69 matching syscall results**, full user buffers, cursor/CLOEXEC observations,
final inode data and complete descriptor closure. Eight explicitly listed
flag/directory/path/span policy cases are excluded from equivalence but execute
as observed guest refusals.

Dedicated CI rebuilds the pinned compiler and runs both Make targets. Recovery
receipts correspond to the reconstructed sources and fresh executions, not to
the lost temporary environment's earlier reports.

## Remaining boundaries

Creation/truncation, mutable namespace and inode lifetime, unlink, arbitrary
dirfds, general VFS/mount traversal, permissions, growth, SMP synchronization
and scheduler-backed ownership remain open. The dynamic owner now integrates
[positional I/O](vfs-guest-open-pio.md) and
[shared-OFD lseek](vfs-guest-open-seek.md), each with native and actual-CPL3
fixtures. The remaining boundaries still block full Linux closure.
