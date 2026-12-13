# Owned preadv2/pwritev2 in the fixed disk-init runtime

The HIA frame owner handles x86-64 `preadv2` (327) and `pwritev2` (328)
with owned vector arrays and payload buffers. The route retains the complete
1,024-entry importer, private descriptor table, physical copy terminal and
flat payload used by [readv/writev](native-disk-init-owned-iovec.md) and
[preadv/pwritev](native-disk-init-owned-piov.md). The existing
`open_owner_rwf` and `ram_file_positional` objects provide per-call flag
admission, file staging and publication. Their native bytes remain unchanged.

The profile has two resident files of at most 4,096 bytes each, eight
descriptor/OFD slots, one process on one BSP, and stable mappings throughout
a call. The implementation retains those capacity, generation and execution
pin limits. General filesystems, fault recovery, scheduling, SMP and complete
Linux acceptance remain HOLD.

## Raw arguments, positions and error order

The syscall number, descriptor, vector count and R9 flags use their low 32
bits. The original R10 word supplies the complete signed 64-bit position.
Exactly `0xffffffffffffffff` selects the current shared OFD cursor. Other
negative R10 words return EINVAL before descriptor, mode or vector access,
including zero-count requests. A positive word whose low 32 bits are all ones
still denotes an explicit position. R8 is preserved and does not participate
in x86-64 position construction.

An independent scalar request selects the existing sequential or positional
admission path. A count-zero preflight checks the descriptor, access mode,
canonical state and execution pin before importing the vector array. The
original 136-byte request and complete saved registers remain unchanged.

The importer captures every descriptor before payload effects. It checks
the complete table range, captures chunks of at most 4,096 bytes, and checks
negative lengths in complete rows before accessing later table pages. Its
separate data-range pass follows complete capture. The existing single-vector
clamp and multiple-vector range rules remain in force. An unaligned 1,024-row
array can cross five independently backed physical pages. A read destination
may overwrite its user descriptor array without changing captured descriptors.

A zero imported total returns before checking flags or adding the position
and length. For a positive total, the full capped logical total is checked
against the originally selected explicit position or shared cursor. This
signed overflow check precedes flag validation and the resident transfer
bound. An append override therefore cannot hide overflow in the original
selected position. A positive read at EOF still validates its flags.

## Per-call flags

The known flag mask is `0x1ff`, including `RWF_NOSIGNAL`. The pinned contracts
are retained in [the UAPI flag definitions](../tests/linux_reference/preadv2_locked/include/uapi/linux/fs.h)
and [the kernel flag admission helper](../tests/linux_reference/preadv2_locked/include/linux/fs.h).

| Flag or combination | Resident behavior |
| --- | --- |
| HIPRI (`0x01`), DSYNC (`0x02`), SYNC (`0x04`) | Accepted by the retained RAM owner |
| APPEND (`0x10`) | Select inode EOF for this write |
| NOAPPEND (`0x20`) | Suppress persistent O_APPEND for this write |
| NOSIGNAL (`0x100`) | Accepted by the retained RAM owner |
| Any bit outside `0x1ff` | EOPNOTSUPP |
| APPEND and NOAPPEND together | EINVAL after the unknown-bit check |
| NOWAIT (`0x08`), ATOMIC (`0x40`), DONTCACHE (`0x80`) | EOPNOTSUPP after the conflict check |

Thus unknown-plus-conflicting flags return EOPNOTSUPP, while a known
APPEND/NOAPPEND conflict also containing NOWAIT returns EINVAL. High R9 bits
do not change the low-32-bit flag interpretation. Accepted synchronization
and priority flags do not qualify a general durable or asynchronous storage
implementation.

Per-call APPEND and NOAPPEND do not modify the persistent OFD flags. Reads
use the selected position without applying append relocation. Positive writes
use the admitted effective position, including the append override, while
retaining the original selected-position overflow rule.

## Transfer and publication

Read data is staged before scattering through the physical copy terminal.
Write data is gathered into the flat payload. The transaction is then
prepared again for exactly the successfully transferred prefix, and the
retained file owners publish that prefix once. A later payload fault preserves
a positive return. The shared OFD cursor changes only when the original full
R10 word selected current-position operation. Explicit-position calls retain
the complete descriptor/OFD graph.

A zero-prefix write fault has a separate resident-file effect. If the
admitted effective position lies beyond EOF, within capacity, and has room
for an inode generation increment, the gap is zeroed and size becomes that
position before EFAULT. This path uses the admitted APPEND/NOAPPEND position.
It changes inode data, generation and size without changing descriptor/OFD
state, persistent flags, cursor or the execution-pin tail. A first-byte fault
at the existing append EOF therefore leaves size and cursor unchanged.

Writes at or beyond the 4,096-byte resident limit can return ENOSPC even
where Linux shmem would extend a file. Inode or OFD generation exhaustion and
pin admission retain the existing bounded-owner policies. Linux reference
observations and resident capacity policy are recorded separately.

## Composition, context and arena

The full image still contains 77 native objects. Relative to the adopted
arena image, 76 objects retain all 2,156,648 bytes; only the frame caller
changes. Its 17 imported providers include the two retained RWF objects.
Eight provider exports shared with earlier compositions are checked for exact
native byte equality. The caller has 28 private functions and 31 external
call sites.

The outer system context grows from 106,496 to 122,880 bytes. The retained VM
delegate still borrows exactly its original 81,920-byte prefix, and ownership
logic keeps its 65,600-byte prefix. Existing vector scratch regions retain
their offsets. New private regions are explicit in the ABI and runtime
report:

| Region | Byte offset | Bytes |
| --- | ---: | ---: |
| Captured descriptor table | 81,920 | 16,384 |
| Flat vector payload | 98,304 | 4,096 |
| Independent scalar request | 102,400 | 136 |
| Copy request | 102,536 | 64 |
| Copy plan | 102,600 | 192 |
| Vector control | 102,792 | 32 |
| RWF transaction | 106,496 | 8,408 |
| RWF RAM request | 114,904 | 4,128 |

The RWF transaction contains its 48-byte request, 4,232-byte owner plan,
RAM working data, ownership binding and 4,128-byte RAM reply. Every slice is
bounded within the outer context. The high physical arena profile is adopted
before the canonical build. Its restoration guard now accepts only a complete
single-value integer JSON literal for each authorized constant edit; focused
controls reject extra or duplicate keys, suffixes and other literal shapes.

The mandatory synchronous boot-stack proof remains required. Its scope ends
at user handoff and does not prove general syscall or nested-interrupt stacks.

## Qualification and reproduction

The focused native suite executes 1,372 cases with the actual HIA caller,
six scalar objects, four positional objects and two RWF objects. It retains
387 positional and 325 sequential vector controls and adds 660 flag,
position, generation, pin and sparse-publication controls. Host ownership and
copy terminals use ordinary-memory doubles. Every case compares the complete
raw frame, modeled pages, canonical state and pin tail. Explicit-position
cases additionally require the complete descriptor/OFD graph to remain
unchanged. Source snapshots, tool identities, commands, reports and loaded
native text are reread before PASS.

Four disk programs run on both PC and Q35. The complete new suite has eight
boots and 246 syscall entries and returns, including 64 preadv2 and 48
pwritev2 calls. Thirty actual lseek observations inspect cursors, and ten
F_GETFL observations inspect persistent status flags. Twelve calls complete
all 1,024 descriptors. Full user and anonymous pages, canonical state,
allocator/page-table publication, return registers and all 40,960 bytes of
the added outer-context suffix are compared. QMP observes and stops the
guest without modifying live memory or registers. Per-call kernel state is
not captured.

The semantic oracle imports words independently and models RWF position and
flag rules directly. A separate byte-level scratch replay is checked against
that semantic model. Both derive file lengths from actual fixture bytes.
The independent Linux reference suite retains its own pinned 7.3.4 kernel,
host environment and complete file/cursor/flag observations. Its results do
not remove the resident profile's capacity limits.

`test-disk-init-owned-piov2-caller` and
`test-disk-init-owned-piov2-runtime` run in the native ext2/VFS workflow.
`--smoke` runs a development case without qualifying the full guest suite.
The release evidence also retains the earlier vector, scalar, positional,
file-status, pathname and open regressions on the same frozen image. Each
campaign has a closed archive, complete file index, recorded process exit,
and full byte/SHA readback before any duplicate raw output is retired.
