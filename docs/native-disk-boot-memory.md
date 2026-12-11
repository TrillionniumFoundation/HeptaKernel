# Native HIA disk-boot memory admission

`src/disk_boot_memory.hepta` admits the loader metadata and fixed physical
resources needed by the bounded disk-init runtime. It calls the existing HIA
Multiboot map parser, E820 coverage owner and reservation owner through a
separately admitted four-object graph. It does not start an allocator, reset a
device, release memory, or authenticate a bootloader.

This resolves a concrete integration requirement: the earlier foundation
allocator exercise used physical 4–8 MiB, overlapping the newer VirtIO DMA
area and driver context. The disk-init path must admit and permanently retain
its own resources before it performs device I/O. The foundation image remains
a separate target; its allocator exercise must not run inside this runtime.

## Native interface

```text
native_disk_boot_memory(request: readbuf, lowmem: readbuf, work: mutbuf) -> u64
```

The machine-readable contract is
[`disk-boot-memory-abi.json`](../compatibility/disk-boot-memory-abi.json).
The three resident, disjoint roots have exact lengths 32, 1,048,576 and 12,288
bytes. The first two roots are immutable during the call. The caller owns the
work root exclusively and supplies a zero first 128 bytes.

| Request offset | Little-endian `u64` value |
| --- | --- |
| 0 | Multiboot loader EAX value |
| 8 | Multiboot loader EBX physical address |
| 16 | Linked kernel start, exactly `0x100000` |
| 24 | Page-aligned linked kernel end, at most `0x3ff000` |

The guest bootstrap supplies the actual incoming EAX and EBX. Its low-memory
root represents physical `[0, 1 MiB)` through an identity mapping. The owner
accepts metadata only inside `[0x1000, 0xa0000)` and checks the complete
extent before each metadata read. The bootstrap and bootloader still have to
provide readable, stable handoff memory. Numeric bounds and a view length do
not establish physical provenance or prove a mapping is readable.

Supported metadata includes the fixed 116-byte information record,
variable-width memory-map records, an optional table of at most 64 modules,
and bounded loader, command-line and module strings. The map is limited to
3,584 raw bytes and 128 canonical rows. Each accepted string must terminate
within its supported window and 4,096-byte bound. Unsupported information
flags or metadata placement are refused explicitly. This interface does not
accept UEFI handoff.

Module payloads are never read or executed. Their nonempty physical intervals
are retained as reservations, including overlapping module intervals. The
runtime cannot reuse a module interval merely because it does not currently
consume the payload.

## Resource ownership

The owner verifies usable RAM coverage and checks the kernel, metadata,
modules and fixed resource reservations before publishing its receipt. The
resource extents include complete boundary pages, not just the bytes touched
by a buffer.

| Permanent region | Start, inclusive | End, exclusive |
| --- | --- | --- |
| Loader and low-memory exclusion | `0x0` | `0x100000` |
| Linked image, stacks, page tables and resident state | `0x100000` | Actual linked kernel end |
| VirtIO DMA and boundary pages | `0x3ff000` | `0x40a000` |
| Driver context and boundary pages | `0x4ff000` | `0x501000` |
| 4 MiB disk snapshot and boundary pages | `0x7ff000` | `0xc01000` |

These are static reservations for one bootstrap processor. Admission is not
allocation, and the receipt is not an allocator bitmap. No release or reuse
operation exists in this contract. The fixed buffers remain reserved until
halt, including after a device timeout that may leave DMA outstanding.

The bootstrap may initialize its linked image before this call. It must wait
for successful admission before writing the separate DMA, context or disk
snapshot regions, including their boundary bytes, or initializing the device.
The first driver call requires an explicitly initialized zero context; that
initialization belongs after admission. Once the driver starts, a failure
must retain the context and resource ownership. Clearing the context on a
failure would not establish that device DMA had stopped.

## Receipt and refusal behavior

On success, the first 128 work bytes contain 16 little-endian `u64` values:
magic, version, canonical-row count, module count, information address, map
address, map length, flags, kernel start/end, DMA start/end, context start/end
and snapshot start/end. The exact constants and offsets are in the ABI file.
The owner finishes every admission check before its first receipt store,
writes fields 1–15, and publishes the magic last.

The work root remains exclusive throughout publication. These byte stores do
not provide an atomic transaction for concurrent readers or an SMP memory
ordering guarantee.

| Result | Meaning |
| --- | --- |
| `0` | All required resources admitted; receipt published |
| `-EINVAL` | Invalid root sizes, kernel geometry, map or module record |
| `-E2BIG` | A bounded metadata count or size is unsupported |
| `-ENOMEM` | A required interval lacks acceptable RAM coverage |
| `-EBUSY` | Existing receipt or conflicting retained reservation |
| `-EOPNOTSUPP` | Unsupported handoff flags, metadata placement or string |

Return values retain their complete two's-complement `u64` representation.
Bad root sizes preserve the entire work buffer. A nonzero byte in the receipt
returns `-EBUSY` before low-memory reads and preserves work. Other refusals
leave the receipt zero, but may change private scratch. The contract makes
no whole-work rollback claim for those calls.

## Compilation and graph admission

The new owner uses the existing locked disjoint-view profile. The three
providers retain their complete existing HIA bodies, with only the export
name and link-profile header adapted. No existing source, compiler, profile
or lock is replaced.

| Graph | Objects | ABI records | `rel32` edges | Admission |
| --- | ---: | ---: | ---: | --- |
| Boot memory | 4 | 7 | 3 | Existing native gate with capacity 24 |
| Existing disk/VFS graph | 32 | 67 | 40 | Existing native gate with capacity 32 |

Both ordinary graphs are closed: every import resolves inside its own graph,
and their exported symbol sets are disjoint. Six privileged terminals remain
separately bound. The combined builder verifies all 42 linked objects,
relocations, complete native text and executable load bytes. It does not
claim a new 42-object native admission gate or a general mixed-profile
linker.

## Host qualification

The formal native host run passed 76 calls: 15 successful admissions, 46
functional refusals and 15 `-EBUSY` receipt-reuse refusals. The accepted calls
published 1,920 independently expected receipt bytes. The run retained full
before/after roots, 32-byte guards and host virtual addresses in its compressed
trace. It verified that all 69,763 loaded native text bytes were unchanged.

Accepted cases include ordinary and extended map records, unordered RAM
fragments, supported disabled rows, kernel and metadata boundaries, retained
module intervals, maximum supported metadata counts and bounded strings.
Refusals cover root geometry, unsupported metadata, incomplete maps,
insufficient RAM, reserved boundary pages and module collisions. These are
local functional qualifications of the admission contract.

```sh
make test-native-disk-boot-memory \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler \
  NATIVE_DISK_BOOT_MEMORY_OUTPUT=build/new-disk-boot-memory-run
```

The run directory must be new. The host cases use simulated handoff bytes in
ordinary host memory; their addresses do not certify real physical loader
provenance. Actual incoming register capture, guest page mappings, resource
initialization order and device behavior require the separate disk-init
runtime qualification. Whole-Linux acceptance remains **HOLD**.
