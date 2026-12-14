# Native disk-init import-start host contract

The new ordinary HIA coordinator owns PHASE4, the wrapping import invocation
counter, the exact borrowed VFS state view, and the complete u64 return from the
unchanged ext2 importer. The host campaign exercises the actual importer on fresh
ext2 files and separately uses an instrumented C import to observe call ordering
and high return bits. These are distinct evidence classes.

This document describes the executable campaign and its expected counts. Counts
become observed evidence only when the generated host report is PASS. Runtime
integration, the complete boot-stack proof, physical roots, device I/O and guest
execution require their own qualification.

## Roots and sequencing

| Public root | Exact bytes | Mutability | Provider view |
| --- | ---: | --- | --- |
| Resident ext2 image | 4,194,304 | Read only | Complete image |
| Two-file import request | 107 | Read only | Complete request |
| Existing startup aggregate | 184,240 | Mutable | State at offset 74,128, length 9,024 |

All three public sizes are checked before any write or provider call. A mismatch
returns u64 -22 and preserves every root. For admitted shapes, the caller writes
the value 4 to startup offset 48, increments the u64 word at offset 88 modulo
2^64, then passes the three provider views. The borrowed state loan ends before
the caller returns the provider's complete u64 status.

The caller has no status publication field. In particular, startup offset 96 is
unowned and must remain unchanged. The observer changes three state words even
when returning a nonzero status. Those effects must remain visible; the caller
does not clear or restore the provider's state.

The preserved startup intervals are given as offset and length:

| Offset | Length |
| ---: | ---: |
| 0 | 48 |
| 56 | 32 |
| 96 | 74,032 |
| 83,152 | 101,088 |

These intervals total 175,200 bytes. The image and request also remain unchanged.
The host allocations establish pointer separation and byte preservation; guest
mapping and physical ownership are established by the runtime proof.

## Original HIA provider campaign

The component builder compiles the exact original ext2_vfs_import source with
the released subviews compiler and the caller with the released disjoint
compiler. The ordinary graph retains its two objects, three ABI records, one
relocation and the existing capacity of 24. The host test first verifies that
component report and every source, tool and native artifact it binds.

All controlled libraries and all 18 changed callers are compiled and frozen
before any filesystem fixture is authored. The fixture helper then creates two
ordinary 4 MiB files with e2fsprogs:

| Block size | Inode size | Revision | Block count |
| ---: | ---: | ---: | ---: |
| 1,024 | 128 | 1 | 4,096 |
| 4,096 | 256 | 1 | 1,024 |

The helper writes fresh 4,096-byte alpha and 3,073-byte beta payloads, runs
e2fsck, and reads the files back with debugfs. Expected VFS state comes from
those independently read payloads and the existing imported_state serializer;
the native parser never constructs an expectation.

Each geometry has 26 calls with admitted outer shapes:

- Default and reversed 107-byte requests each succeed once, then reject a
  replay against the already imported state with -16.
- Six malformed query header cases and four malformed first-packet lengths
  return -22 without changing the provider state.
- A missing first or second file uses a replacement path of exactly the same
  length and returns -2.
- Five independently dirty state positions each reject an invalid query and a
  garbage image with -16. These ten calls check that busy-state refusal occurs
  before query or filesystem parsing.

The campaign does not guess the errno for arbitrary corrupt filesystem images.
Its garbage-image cases already have a dirty destination, so the existing
documented busy-state precedence determines their expected result.

This gives 52 admitted original-provider calls: four successes and 48 refusals.
Fifteen outer-shape cases add coordinator entries with no admitted provider
call, giving 67 entries in the graph containing the original HIA provider. The
provider is uninstrumented, so its count is described as admitted calls rather
than a separately measured import counter.

## Controlled import observations

The second graph links the unchanged native coordinator to the test-only C
observer. It does not implement ext2 and is not credited as original-provider
execution. It checks the exact three pointers and lengths before reading the
borrowed views, then records 22 u64 observations:

- Actual import count and any argument error.
- PHASE4 and the incremented counter at import entry.
- All three provider lengths and the image, request, startup and borrowed-state
  addresses.
- Selected full-u64 return status.
- First and last image/request words, and the three state words before writes.
- The unowned startup word at offset 96 and the pre-call phase/counter.

The observer then writes distinct words at state offsets 0, 128 and 9,016 and
returns the configured status. Its arithmetic is unsigned u64. Twelve statuses
include zero, small refusals, bit 31, bit 32, mixed low/high bits, bit 63, u64 -22
and UINT64_MAX. They are crossed with counters 0, 1, UINT64_MAX-1, UINT64_MAX and
two prior phases. These 96 calls directly measure 96 controlled imports.
Fifteen shape refusals retain zero observer calls, for 111 controlled-graph
coordinator entries.

Every production entry compares all 4,378,651 root bytes and all 192 external
guard bytes. Dirty random startup bytes exercise retention outside the three
state-word writes. Full original and controlled outputs, including failure
effects and pre-call counters, are independently replayed from saved artifacts.

## Compiled normal-return controls

Each changed caller must compile twice with the released native disjoint
compiler under an empty PATH, retain the production ABI, link with no undefined
symbols, and pass exact native caller text binding. It is then invoked against
the C observer with a bounded allocation and must return normally while
disagreeing with the independent expected outcome. A compiler rejection, trap
or guard corruption is a failed qualification, not a successful control.

The 18 controls cover:

- Accepting each of the three wrong public sizes.
- Wrong, omitted, or late phase publication.
- Wrong increment, reset, omitted, or late counter publication.
- Wrong borrowed state base or length.
- Discarded or truncated full-u64 status.
- Clearing the first state byte before the import.
- Restoring the original first state word after the import.
- Publishing status to unowned startup offset 96.
- Updating the wrong counter offset.

Late-publication controls use entry observations to expose the wrong order even
if final words match. The rollback control preserves the actual original first
state word and restores it after the import, so its defect is observable without
inventing an error or causing a bounds trap. The changed-size controls are
bounded by pointer/length checks in the observer before any provider access.

## Evidence totals and retained artifacts

| Evidence | Expected count |
| --- | ---: |
| Original-graph coordinator calls | 67 |
| Admitted original-provider calls | 52 |
| Original outer-shape refusals | 15 |
| Controlled-graph coordinator calls | 111 |
| Observed controlled import calls | 96 |
| Controlled outer-shape refusals | 15 |
| Production coordinator calls | 178 |
| Compiled normal-return control calls | 18 |
| Total native coordinator entries | 196 |
| Guest executions | 0 |

The trace stores SHA256 references to complete guarded roots. Each unique byte
string is retained once as a gzip blob, with raw length/hash and compressed-file
identity in root-blobs/index.json. Reusing an unchanged 4 MiB image does not
duplicate it in every trace row. This deduplication does not replace live
comparison: each call still compares every root byte and guard, then saved
readback decompresses and verifies each unique blob and reconstructs every
production and control result without adding native-call credit.

The output also retains the random seed, before-call and returned journals,
fresh images, authored payloads, debugfs dumps, complete fixture command logs,
all changed sources, both native compiler stdout/stderr streams, object files,
shared libraries, exact text bindings, source snapshots and the final report.
Every source, tool, fixture file, object, library and loaded text is reread before
PASS. The trace and root blobs make provider side effects and normally returning
controls reviewable without embedding hundreds of repeated multi-megabyte hex
strings in JSON.

This campaign qualifies the coordinator and bounded resident import contract.
It does not establish a mounted filesystem, demand loading, concurrent VFS
ownership, privileged device access, syscall dispatch or Linux-wide coverage.
