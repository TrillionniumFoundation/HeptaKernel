# Native HIA allocation across variable-size physical arenas

`src/pmm_multi_arena.hepta` coordinates 1–32 disjoint arenas, each containing
1–65,536 physical 4 KiB pages. The pinned Core v8 native compiler emits the
complete allocator directly as freestanding x86-64 machine code. One call
validates the entire packed state, selects an arena, and updates its allocation
bitmap and free count. Selection follows table order; the arenas may appear in
any physical-address order.

Each arena uses the existing `src/kernel.hepta` state format. This permits the
original single-arena allocator and its validator to inspect a contained arena
without format conversion. The coordinator provides aligned single-page
allocation, release by physical address, and aggregate free-page counts.

## ABI and packed state

The entry uses the existing three-buffer native calling convention:
`f0(request, request_bytes, reply, reply_bytes, state, state_bytes) -> u32`.
The request is exactly 32 bytes and the reply exactly 24 bytes. All words are
little-endian u64 values.

| Request | Operation |
| --- | --- |
| `(0, alignment_pages, 0, 0)` | Allocate the first available aligned page, in table order |
| `(1, physical_address, 0, 0)` | Release an allocated, non-reserved page |
| `(2, 0, 0, 0)` | Return the total number of free pages |

Alignment is a power of two in `[1, 2^40]` pages and applies to the physical
page number. A successful reply is `(0, physical_address, arena_index)` for
allocation or release. A count reply is `(0, total_free, UINT64_MAX)`.
Physical address zero is a valid result when an admitted arena contains it.
The status word distinguishes success from failure.

The state starts with three words: magic `HKMA0001`, version `1`, and the arena
count. Next come `count + 1` absolute byte offsets. The first offset must be
`32 + 8*count`; the final offset must equal the complete state length. Each
adjacent pair bounds one arena. Metadata is packed without gaps, so later arena
headers can have unaligned byte offsets. The maximum state length is 264,480
bytes.

Each arena contains the existing 64-byte header—PMM magic, page count, physical
base, reserved prefix count, free count, and three zero words—followed by exactly
`ceil(page_count/8)` bitmap bytes. Set bits mean occupied. Every reserved prefix
bit must be set; unused trailing bits must be zero; the free count must equal
the number of clear valid page bits. The physical base is page aligned and the
complete interval lies below or ends at `2^52`.

## Whole-state admission before mutation

Every operation validates every arena, including ones the operation will not
select. The coordinator checks the offset table, exact extents, geometry,
reserved words, reserved bits, tail bits, free counts, and pairwise physical
disjointness. A corrupt or overlapping later arena prevents an allocation from
an earlier arena. No allocation metadata is written until this scan completes.

Allocation rounds the first usable physical page number up to the requested
alignment and checks each aligned candidate's current bitmap bit. Release
requires membership in exactly one validated arena, a page outside its reserved
prefix, and an occupied bit. Success toggles only that bit and updates that
arena's free count. Querying the count leaves all state unchanged.

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Reply length is not 24; reply and state are untouched |
| 2 | Request length is not 32 |
| 3 | Unknown operation |
| 4 | Invalid layout, metadata, geometry, bitmap, or overlapping arenas |
| 5 | No free page satisfies the requested alignment |
| 6 | Invalid alignment or nonzero unused argument |
| 7 | Invalid release address, reserved page, or page already free |

After reply-length admission, failures write `(status, 0, UINT64_MAX)` to the
reply and preserve the entire state. The caller provides disjoint, live request,
reply, and state buffers and exclusive ownership throughout each call.

## Native verification

```sh
make test-pmm-multi-arena HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The host test decodes arenas into Python sets, checks sorted physical intervals,
and predicts the entire resulting metadata image independently. It exercises
32 reproducible randomized traces, table-order selection, exhaustion, reuse,
unaligned physical bases relative to requested alignment, maximum arena count
and bitmap length, the full 264,480-byte state, malformed offset tables, late
corruption, and protected prefixes. Contained states are also read by the
original independently compiled single-arena PMM object.

A separate process places request, reply, and state at both ends of mappings
bounded by inaccessible pages. Query and refusal cases use read-only state
mappings. Two compilations with empty `PATH` must reproduce the original object,
and its `.text` must match the hosted shared object. Four separately compiled
HIA mutations test skipped later validation, skipped overlap checks, skipped
bitmap checks, and missing bitmap writes. Their incorrect results must be
detected by the independent oracle.

The aggregate native report records the observed counts, source/compiler/object
hashes, guards, and negative controls in `build/pmm-multi-arena-report.json`.

## Physical RAM execution in QEMU

```sh
make test-pmm-multi-arena-boot HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The separate Multiboot test observer imports every loader-supplied 20/24-byte
memory-map record, rejects unsupported or truncated rows, and passes the complete
canonicalized map through the original native HIA E820 validator for all three
arenas. The image, bootstrap stack, Multiboot information, and map buffers lie
below 4 MiB; the physical arenas are disjoint 17-, 3-, and 257-page ranges at
6 MiB, 4 MiB, and 8 MiB respectively. Their reserved prefixes contain 2, 1, and
9 pages. Both the allocator and E820 machine-code bytes are bound to the final
ELF64 image and the QEMU-loadable ELF32 container.

On PC with 32 MiB RAM and Q35 with 64 MiB RAM, the observer executes 537 HIA
operations per positive boot. It allocates all 265 initially free pages, fills
every allocated physical page with an address-dependent pattern, observes
exhaustion, reads back all 512 words on each released page, rejects double
release, and completes an aligned allocation/release reuse cycle. The complete
285-byte packed state and its guards are checked after every operation against
an independently generated expected state. Both runs finish at the exact
original allocation state.

Each platform also requires an actual malformed-late-arena refusal and three
detected negative controls: a native HIA implementation that skips later-arena
validation, a native HIA implementation that omits the bitmap change, and an
observer that corrupts an allocated physical page. All failures must reach an
explicit diagnostic exit; timeouts or triple faults do not count. The ten-run
report is `build/pmm-multi-arena-boot-report.json`; the dedicated workflow retains
the reports and boot images.

The test observer's mode switch, transport parsing, page tables, physical
readback, and exit path are GNU assembly. These are explicitly separate from
the native HIA allocation implementation and do not close the all-HIA boot gate.

## Integration scope

This component replaces the fixed two-eight-page restriction for allocation
coordination. Firmware discovery, reservation provenance, concurrency control,
generation-bound physical ownership, NUMA policy, and Linux page-allocation
semantics are separate requirements. A bitmap records occupancy; a release
caller must own the page being released. The bitmap/count writes form a
single-owner operation, not a multiword atomic transaction or crash recovery
protocol. The original fixed-arena components and full Linux acceptance
obligations remain available and unchanged.
