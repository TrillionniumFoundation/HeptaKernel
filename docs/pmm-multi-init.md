# Native HIA firmware discovery and PMM initialization

`src/pmm_multi_init.hepta` converts a bounded canonical firmware map and explicit
reservations into the packed state consumed by `src/pmm_multi_arena.hepta`.
The implementation discovers usable runs, sizes the metadata, validates every
input record, and initializes every header, offset and bitmap in native HIA.
The caller does not select individual arenas or construct their allocation
metadata.

The operation supports up to 128 firmware rows and 128 reservation rows inside
a caller-supplied physical-address window. It creates 1–32 arenas, each with
1–65,536 pages. The physical page size is 4,096 bytes, and the address window
must end at or below `2^52`.

## ABI

The entry is `pmm_multi_init(request:readbuf, reply:mutbuf, state:mutbuf) -> u32`,
with the native six pointer/length arguments exported as `f0`. Request, reply
and state storage must be disjoint. The request must remain immutable and the
caller must exclusively own the mutable buffers for the entire invocation.

The request begins with eight little-endian 64-bit words:

| Offset | Field | Accepted values |
| --- | --- | --- |
| 0 | Version | 1 |
| 8 | Operation | 0 to measure, 1 to initialize |
| 16 | Window start | Page aligned |
| 24 | Window end | Page aligned, greater than start, at most `2^52` |
| 32 | Firmware row count | 0–128 |
| 40 | Reservation row count | 0–128 |
| 48, 56 | Reserved | Both zero |

Next come exactly `firmware_count` 24-byte records: base `u64`, byte length
`u64`, type `u32`, and extended attributes `u32`. These use the canonical
24-byte E820 form already consumed by `src/e820_region.hepta`. The caller must
canonicalize legacy 20-byte rows and supply their enabled attribute. A raw
Multiboot or UEFI buffer is not this ABI.

Finally come exactly `reservation_count` 16-byte records: base and byte length,
both `u64`. Reservations need not be page aligned and may overlap one another.
They override usable firmware rows. No extra bytes are permitted in the request.

The reply is exactly 32 bytes: `(status, required_state_bytes, arena_count,
free_pages)`, each `u64`. The returned `u32` equals the reply status. Measuring
never accesses the state contents and returns the exact metadata requirement.
Initializing requires the state length to equal that requirement, and replaces
its contents with a complete valid packed allocator state. The wrong-size reply
also returns the required size, arena count and free-page count.

| Status | Meaning | State effect |
| --- | --- | --- |
| 0 | Measurement or initialization succeeded | Initialization writes the complete state; measurement writes nothing |
| 1 | Reply length is not 32 | Reply and state untouched |
| 2 | Malformed request shape, version, operation, count or reserved words | State untouched |
| 3 | Invalid address window or any zero-length/overflowing input record | State untouched |
| 4 | No wholly usable page remains | State untouched |
| 5 | Discovery would require more than 32 arenas | State untouched |
| 6 | Initialization state length is not exact | State untouched |

Failure replies other than status 6 contain zero size and counts. Validation
precedence follows the table's shape checks, window and record validation,
discovery, then destination size. Even disabled firmware rows and records
outside the requested window must have nonzero length and a representable
exclusive end, consistent with the existing E820 admission component.

## Discovery and reservation rules

An enabled type-1 row is usable only when its nonvolatile attribute is clear.
The usable space is the union of all such rows. Any enabled row with another
type, any enabled nonvolatile type-1 row, and every explicit reservation exclude
their byte ranges. Disabled firmware rows do not grant or exclude memory.
Unknown enabled types therefore exclude memory. Additional attribute bits do
not change this policy.

The HIA code sweeps record endpoints through the supplied window. It combines
adjacent usable byte intervals before rounding their start up and their end
down to page boundaries. Thus two adjacent partial-page firmware rows can
together admit a whole page, while a one-byte reservation removes every page
that touches that byte. The algorithm visits record endpoints rather than
walking every page through an arbitrarily large physical-address hole.

The resulting free runs are ordered by physical address and divided into
chunks of at most 65,536 pages. Each chunk becomes an arena in the existing
`HKMA0001` layout. All pages initially have clear allocation bits, the free
count equals the page count, and the reserved-prefix count is zero. Reserved
pages are absent from the discovered arenas; they are not exposed as occupied
pages that the allocator could later release.

There are two complete passes over the same immutable request. The first
computes the final count and exact metadata length without state writes. Only
after all input records, the 32-arena bound and destination extent have passed
does the second pass emit headers, offsets and zero bitmaps. A late invalid
record, excessive fragmentation, or short destination cannot leave a partially
initialized state. This is an exclusive-owner operation, not an SMP or crash
recovery transaction.

The caller must reserve the kernel image, stacks, metadata storage, firmware
transport buffers, modules, devices and every other live allocation that lies
inside the window. This component processes the supplied reservation list; it
does not discover which physical objects the caller owns.

## Native acceptance

```sh
make test-pmm-multi-init HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The Python oracle unions and subtracts sorted interval sets independently of
the HIA endpoint sweep, then constructs the expected complete metadata. The
native suite compares every reply and every state byte, includes 2,048 seeded
random maps, and covers exact 32/33-arena transitions, the 264,480-byte maximum
metadata size, huge address holes, a final page ending at `2^52`, overlapping
rows, byte reservations, nonvolatile rows, invalid late records and wraparound.

Guarded child-process tests put every buffer at both exact mapping edges, use
inaccessible pointers for zero-length buffers, protect requests as read-only,
and protect every state that must remain unchanged. Successful states are
passed to the original native multi-arena allocator for independent validation
and complete allocation/exhaustion/release cycles.

Five genuinely compiled negative controls must be detected: skipping later
record validation, ignoring reservations, admitting persistent memory, rounding
an unaligned free-run start down, and writing a dirty bitmap. The suite also
checks object/shared-library machine-code identity, no unresolved symbols and
two byte-identical native compiler runs with an empty `PATH`. Its report is
`build/pmm-multi-init-report.json`.

## Runtime firmware discovery and physical RAM execution

```sh
make test-pmm-multi-init-boot HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The separate Multiboot observer forwards the actual raw loader map to
`src/multiboot_mmap.hepta`. That native HIA component validates and canonicalizes
the 20/24-byte records. Native HIA discovery then measures and initializes
the allocator state with the exact measured destination length. No packed allocator state or
selected arena list is compiled into this fixture. The address window is
4–12 MiB; the bootstrap image, stack, metadata and transport buffers are below
4 MiB. Three explicit reservations include a one-byte exclusion and a two-byte
exclusion crossing a page boundary.

The observer emits the raw loader stream, native canonicalization results,
canonical discovery request, measurement and initialization replies, complete
generated state, and every allocated physical address through
a length-delimited diagnostic stream. The host's independent interval oracle
must reproduce the exact measured size, every metadata byte and the complete
address sequence from that actual input. The original canonicalizer,
initializer, allocator and E820 machine-code sections must be unchanged in
both linked boot containers.

On PC with 8 MiB RAM and Q35 with 12 MiB RAM, the suite requires different
firmware requests and resulting free-page counts. In the recorded local run,
these were 985 and 2,008 pages, with 444-byte and 572-byte metadata respectively.
These counts are observed evidence; the test computes expected counts from each
new loader map. Both boots exhaust all discovered pages, fill every physical
page, check all 512 words during release, and restore the exact original state.
Seven physical pages touched by the byte reservations are independently seeded
and must retain every word. Their complete physical extent is admitted first
by the original native HIA E820 gate. The unused metadata capacity and buffer
guards must remain unchanged.

Each platform additionally runs a malformed final reservation that must be
rejected in both measurement and initialization, plus four detected controls:
native code skipping later-record validation, native code ignoring reservations,
native code writing a dirty bitmap, and an observer corrupting an allocated
physical page. The reservation mutant must actually allocate protected physical
sentinel pages and reach the explicit integrity-failure exit. The physical
corruption control must first produce the correct state and address sequence,
then fail physical readback. Each platform additionally requires a malformed
late raw map record to be rejected before canonicalization writes, plus two
detected parser mutants: skipping that late record and disabling legacy rows.
The latter must reach an actual native E820 admission refusal. Timeouts and
missing terminal diagnostics fail the test. The eighteen-case report is
`build/pmm-multi-init-boot-report.json`;
the dedicated workflow retains the reports, boot images and binary diagnostic
streams.

The raw loader-record parsing and canonicalization now run in native HIA.
The Multiboot header and pointer-range checks, bounded raw byte copy, mode
switch, identity page tables, physical readback and diagnostic transport remain
GNU assembly. This test does not close the all-HIA transport or boot gates.

This component closes bounded firmware-to-allocator metadata construction. It
does not claim unrestricted firmware support, unbounded memory or arena count,
memory hotplug, NUMA placement, multi-owner locking, page-table integration, or
complete Linux acceptance. The existing full Linux acceptance remains HOLD.
