# Native shared-OFD lseek

`src/vfs_open_owner.hepta` now implements Linux x86-64 `lseek` (8) for
`SEEK_SET`, `SEEK_CUR`, and `SEEK_END` in the existing canonical inode and
dynamic open-file-description owner. The actual CPL3 entry passes the three
syscall registers to the native owner and returns its full 64-bit result.
The owner resolves the descriptor, computes the signed offset, checks bounds,
and publishes the shared cursor and its version itself.

Opening the same inode twice gives independent offsets; `dup` aliases the
same offset. Seeking through either alias changes the shared open description.
Closing one alias and reusing its descriptor for another inode preserves the
other alias's identity and offset. Read-only and write-only regular-file
descriptors both allow seeking.

## Offset and I/O semantics

The canonical cursor is a nonnegative signed 64-bit file offset, independent
of the fixture's 4096-byte backing capacity. Seeking beyond EOF or beyond that
capacity succeeds up to `INT64_MAX`. `SEEK_CUR` uses the current OFD cursor;
`SEEK_END` uses the current canonical inode size, including changes made through
another independent open. A negative result or signed overflow returns
`EINVAL` without changing state. Descriptor and whence arguments use the low
32 bits of their raw syscall register; the signed offset and result retain all
64 bits.

The native and real Linux experiments check an additional boundary: ordinary
read/write validates the old cursor plus requested count before performing I/O.
At `INT64_MAX`, a zero-count call succeeds while a positive-count call returns
`EINVAL`, including an append write. Positional I/O checks its explicit offset
and preserves the canonical OFD cursor. Once its ordinary range check passes,
`O_APPEND` write uses the current inode EOF and updates the shared cursor to
the new end; append `pwrite64` retains the old cursor.

Temporary RAM work views remain bounded by their 4096-byte backing. For a
canonical cursor beyond capacity, the staged cursor is clamped to capacity.
The original cursor is separately retained in the transaction plan and compared
to the canonical OFD. This gives EOF for an admitted large-offset read and
`ENOSPC` for an admitted write beyond the bounded backing. Empty and refused
operations publish no cursor change. Positional reads/writes use their own
effective offsets and retain the full canonical cursor, even when its temporary
work header is bounded. The older standalone RAM primitives and their ABI
remain unchanged.

## Publication and stale operations

A changed cursor advances the OFD epoch once and changes only the epoch and
cursor fields. The descriptor rows, descriptor flags, inode epoch, inode size,
file data, access flags, append flag and reference count are preserved. A seek
to the existing position performs no state stores. If the OFD epoch is already
`UINT64_MAX`, such a no-op still succeeds; a position change returns `EOVERFLOW`
instead of wrapping the version.

Prepared sequential and positional I/O retain the OFD epoch and cursor. Seeking
through the same OFD invalidates the prepared transaction, including seeking
away and then back. A seek through an independent open of the same inode does
not invalidate the first open's transaction. Read-only memory tests check the
absence of state stores for no-op and refused seeks; native stale-plan tests
exercise all four existing read/write forms after these transitions.

The state belongs to one exclusive owner for the whole call. Request, reply,
state and user regions must be live and disjoint. This implementation retains
the existing single-owner publication contract; SMP locking and recovery from
a fault during metadata stores require subsequent integration.

## Native ABI

The existing three-buffer owner entry gains phase 3. The request is exactly
48 bytes and state exactly 8992 bytes; the reply needs at least 96 bytes.

| Request byte offset | Meaning |
| --- | --- |
| 0 | Phase 3: immediate native seek |
| 8 | Operation 7 |
| 16 | Raw descriptor argument |
| 24 | Raw signed 64-bit offset |
| 32 | Raw whence argument, narrowed to 32 bits |
| 40 | Reserved, zero |

Reply word 0 is the structural status, word 1 is the signed errno or zero,
and word 2 is the resulting position on success. Other reply words are zero.
The ordinary status is zero, including Linux error returns. Malformed buffers
or canonical state return structural status 2 with `EIO`; a reply shorter than
96 bytes returns structural status 1 without writing it. Descriptor lookup
precedes whence and signed-offset checks, matching the independently observed
`EBADF` ordering for invalid descriptors.

## Independent evidence

The native campaign executes 1,739 model, signed-boundary, malformed-state,
stale-plan and protected-memory checks. A separate real Linux campaign compares
192 raw `lseek` calls, shared and independent offsets after every operation, and
unchanged file data. Five separately compiled HIA mutants must be rejected.

The actual CPL3 fixture executes 53 syscalls, interleaving `openat`, `dup`,
`close`, `fcntl`, all four existing I/O calls, and `lseek`. Every syscall checks
preserved general registers and the user stack. Reads check returned bytes and
the entire unused output tail. The positive final observation compares all
8992 canonical bytes and the namespace to an independent object graph model.
Every negative return also compares the entire state and user page to pre-call
snapshots. All 53 mixed calls match a separate real Linux oracle backed by two
regular memfd files; no scenario calls are excluded from that comparison.

Six images execute on PC and Q35: the original implementation, four compiled
native mutants (omitted cursor publication, wrong SEEK_END base, unbounded
staging, accepted signed overflow), and a bridge control that truncates the
returned offset to 32 bits. All twelve runs require exact exits, markers,
admitted-frame counts, and refusal counts. The overflow mutant is caught by
the supervisor state observer when it changes state before a negative return;
the other controls terminate at the exact expected CPL3 UD2 address. A crash
or timeout is a failure.

Each image includes 31 complete native HIA objects. Two empty-PATH compilations
must produce identical bytes, and those bytes are checked after symbol renaming,
linking and Multiboot wrapping. Source, observer, object, image, log and CPU
trace hashes are retained in the reports. The existing 586-check open-owner and
661-check positional-owner native suites also remain required, with their
original 28 and 30 PC/Q35 runs.

```sh
make test-guest-open-seek-native test-guest-open-seek \
     HEPTA_COMPILER=/absolute/path/to/native-compiler \
     QEMU=/absolute/path/to/qemu-system-x86_64
```

Dedicated CI runs the new campaign and both older guest suites. Local evidence
is retained under `validation/native-guest-open-seek-20261205/`.

## Remaining integration

The shared owner still has two canonical inodes, eight descriptors, eight OFDs
and 4096 bytes per inode. `SEEK_DATA`/`SEEK_HOLE`, nonseekable devices, persistent
filesystems, general process FD ownership and SMP integration remain open.
The privilege-entry and independent observation bridge still contain explicit
assembly. This increment closes the regular-file SET/CUR/END integration gap;
full Linux acceptance and the complete syscall obligation remain `HOLD`.
