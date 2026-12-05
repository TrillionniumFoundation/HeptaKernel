# Positional I/O through dynamic inode and OFD ownership

This slice connects Linux x86-64 `pread64` (17) and `pwrite64` (18) to the
native owner introduced in [vfs-guest-open.md](vfs-guest-open.md). It uses the
same canonical inode bytes, independently allocated open file descriptions
(OFDs), descriptor aliases, and reference accounting as ordinary `read`,
`write`, `openat`, `dup`, and `close`.

The actual CPL3 fixture interleaves all those operations. It does not start
with a permanently assigned file descriptor, and it does not give an open
description a private persistent copy of the file. There are still two
canonical inodes, eight OFDs, eight descriptors, and one exclusive owner.

## State and publication

The 8992-byte canonical state layout is unchanged. Inode identity and OFD
identity remain different: independently opening `alpha` shares inode bytes
but allocates a new cursor; `dup` shares its source OFD and cursor. Closing
and reallocating either descriptor or OFD retains and advances its epoch.

The positional path has these effects:

| Operation | User buffer | Canonical inode | FD and OFD state |
| --- | --- | --- | --- |
| Positive `pread64` | Copies the validated bytes | Unchanged, including its epoch | Unchanged, including cursor and epoch |
| Positive `pwrite64` | Unchanged | Publishes bytes, size, and one inode epoch increment | Unchanged, including cursor and epoch |
| Zero count or read at EOF | Unchanged | Unchanged | Unchanged |
| Refused or malformed transaction | Unchanged | Unchanged | Unchanged |

The original `vfs_ram_file_pwrite.hepta` object executes `pread`/`pwrite`
against temporary work storage. The work header uses the inode epoch as
its generation, the canonical logical size, and the current OFD cursor.
The positional primitive retains that cursor. The work bytes are a
transaction stage; only the owner can publish them into the canonical
inode. A prepared transaction also carries the FD epoch, OFD epoch,
inode identity and epoch, access mode, append flag, and old cursor.

Before a real store, the owner re-derives the result from current canonical
state and checks all seven native reply/work header words, all 4096 staged
inode bytes, and the exact returned read payload. Sparse writes require
zero bytes between previous EOF and the effective write offset, including
when the backing bytes beyond old EOF were nonzero. Unaffected payload
bytes must match the current canonical inode.

The inode epoch matters independently of the OFD epoch. A write through
another independent open can change inode data while leaving the first
OFD entirely unchanged. The native refusal gate prepares both a read and
a write on one OFD, performs an actual native write through a different
OFD, and confirms that the earlier transactions are refused. An identical
byte write still advances the inode epoch and invalidates the old plan.
Writes to the other inode do not spuriously invalidate the first inode's
valid plan.

The positive publication path skips OFD stores entirely for both positional
operations. Native protected-memory tests make the complete descriptor and
OFD area read-only during successful positional writes; every canonical
page is read-only during successful positional reads. This detects even a
store of an unchanged metadata value. Zero-length, EOF, exhausted-space,
and malformed transactions additionally run with inaccessible user memory
where their validated byte count permits it.

## Native request extension

The owner retains its existing three-buffer entry point and phases. The
six-word request prefix remains 48 bytes.

| Word / offset | Positional meaning |
| --- | --- |
| 0 / 0 | Phase: 0 prepare or 2 I/O commit |
| 1 / 8 | Operation 5 `pread64`, or 6 `pwrite64` |
| 2 / 16 | Raw descriptor; descriptor lookup narrows to 32 bits |
| 3 / 24 | Count, 0 through 4096 |
| 4 / 32 | Raw signed 64-bit file offset |
| 5 / 40 | Reserved; must be zero |

Prepare produces the existing 96-byte plan followed by 4120 bytes of work.
For positional operations, plan word 2 (offset 16) contains the native
effective offset instead of the sequential operation's zero placeholder.
The inode epoch remains plan offset 88. The work generation is that same
inode epoch; the OFD epoch remains separately bound at plan offset 48.

Commit retains the 8392-byte transaction: request prefix at 0, captured
plan at 48, staged work at 144, native reply at 4264, and read payload at
4296. The second buffer is the exact admitted user span; the third is the
complete canonical state. Positive positional I/O never changes the
descriptor or OFD rows in that third buffer.

The contract requires a stable exclusive owner and disjoint request,
staging, canonical, namespace, and user spans. Buffer lengths do not prove
disjointness or prevent an unrelated CPU or fault handler from changing
memory during validation. This fixture owns those boundaries. It does
not claim SMP synchronization or recovery from a fault during publication.

## Linux `O_APPEND` is measured

Each Linux oracle run performs 16 separate raw `pwrite64` probes, followed
by eight raw error-order probes. The probe creates a private file, sets its
cursor to 2, invokes the syscall, and independently checks file bytes,
length, unchanged input bytes, and the cursor afterward. Both non-append
and append descriptors are tested at offsets 0, 3, 8192, signed-range
boundaries, and negative offsets, with positive and zero counts.

Observed Linux behavior is implemented here: a valid `pwrite64` on an
`O_APPEND` OFD writes at current EOF while preserving that OFD's cursor.
The raw offset is still validated; a negative offset or positive
offset-plus-count overflow is refused. The fixture explicitly distinguishes
this from ordinary append `write`, which advances the shared OFD cursor
to the end of the bytes it wrote.

The guest bridge calls the native positional admission subject with zero
count first, so negative offsets are refused before FD lookup. FD routing
then precedes the positive offset-plus-count check. This preserves the
measured Linux distinction between a negative offset on a bad descriptor
(`EINVAL`) and positive overflow on a bad descriptor (`EBADF`). Namespace,
allocation, effective offset, payload, and publication decisions remain in
native HIA; assembly translates registers into those existing interfaces.

## Actual CPL3 and independent observation

The dedicated fixture contains 94 real `SYSCALL` instructions. The
fourth syscall argument comes from user `R10`. Every call checks preserved
general registers, the user stack, and the returned value; the native
frame admission checks the captured return frame and flags. Reads also
check their bytes and the unused output tail. The
terminal success or failure observation is an actual user-mode `UD2`.

The scenario includes independently opened and duplicated descriptions;
sequential reads before and after positional operations; sparse writes;
append `pwrite` through a duplicate; ordinary append `write`; high-bit
descriptor arguments; access-mode refusal; invalid pointers; signed
overflow; zero-length calls; EOF; closing one alias while reusing its
descriptor for another inode; final close and reopen; and the bounded
backing's partial write and `ENOSPC` cases.

The final observer compares all 8992 canonical bytes, the entire namespace,
and buffer canaries to an independent object graph model. Every negative
syscall return compares the complete canonical state and user page with
pre-call snapshots. On the successful image, 14 refused calls must produce
that unchanged-state observation.

Fifteen images run on both PC and Q35. Seven controls change compiled HIA
machine code: omitted read or inode publication, ignored append, missing
native positional read/write bytes, ignored pread offset, and bypassed
user-range admission. Seven bridge controls corrupt the staged tail,
reply cursor, inode epoch, OFD epoch, effective offset, requested offset,
or preserved `R10`. Each control has an exact failure frame, refusal count,
exit code, and terminal CPL3 address; a generic crash is not success.

All 31 complete native `.text` objects in each image are compiled twice
with an empty `PATH` and then byte-bound through symbol renaming, ELF
linking, and Multiboot wrapping. Observer sources, fixture states, objects,
images, logs, and CPU traces are hashed. The runner rechecks observer
source identity before and after execution.

## Linux comparison and bounded exclusions

The separate raw Linux process reserves descriptors 0 through 31 and uses
a limit of 40, so the real lowest-free allocation maps guest slots 0–7 to
Linux slots 32–39. It performs 77 matching calls, checks the whole user
page, every live descriptor's cursor and CLOEXEC, access/append flags, and
both canonical files after every call. All descriptions are closed before
the oracle's final raw open/read/close content check.

Seventeen guest calls are explicitly excluded from Linux parity: two
spans that cross this fixture's one-page user admission boundary, and a
15-call final capacity campaign. Linux regular files do not have this
fixture's 4096-byte backing limit. That capacity campaign and its dependent
observations are checked against the bounded native contract and actual
guest behavior; they are not counted as matching Linux calls.

## Reproduce

```sh
make test-guest-open-native test-guest-open \
     test-guest-open-pio-native test-guest-open-pio \
     HEPTA_COMPILER=/absolute/path/to/native-compiler \
     QEMU=/absolute/path/to/qemu-system-x86_64
```

The new native campaign has 661 checks: 347 mixed ownership operations,
212 boundary/exhaustion cases, 92 corruption/stale-plan checks, and ten
protected-memory cases. It rejects nine actual native mutants, including
missing sparse-gap zeroing over nonzero backing bytes. The existing
586-check open-owner native gate and its original 28 PC/Q35 executions
also run in the dedicated workflow.

This is bounded shared-inode positional I/O. Mutable namespace operations,
`O_CREAT`, unlink/inode lifetime, arbitrary
directory traversal, permissions, blocking faults, process integration,
and SMP ownership remain outside this slice. Full Linux acceptance stays
`HOLD`.

Descriptor `lseek` SET/CUR/END now has a separate native and actual-CPL3
integration in [vfs-guest-open-seek.md](vfs-guest-open-seek.md), including
full signed 64-bit cursors and positional I/O after seeking beyond capacity.

`O_TRUNC` now composes native descriptor allocation and canonical inode
truncation through actual CPL3; [vfs-guest-open-otrunc.md](vfs-guest-open-otrunc.md)
covers preserved old cursors, read-only opens and Linux allocation ordering.
