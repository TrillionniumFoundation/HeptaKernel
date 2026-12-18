# Linux bitmap weight AND / ANDNOT borrowed-view provider

The new source `src/linux_bitmap_weight_pair.hepta.in` implements four LP64 bitmap operators from the fixed Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

| HIA export | Original result type | HIA result |
| --- | --- | --- |
| `__bitmap_weight_and` | unsigned int | u32 |
| `__bitmap_weight_andnot` | unsigned int | u32 |
| `bitmap_weight_and` | unsigned long | u64 |
| `bitmap_weight_andnot` | unsigned long | u64 |

All four take `(left:readbuf, right:readbuf, nbits:u32)`, encoded as five x86-64 argument words. Each readbuf has its own pointer and byte extent. This is an explicit borrowed HIA ABI; Linux's raw C pointer/pointer/count ABI is not being substituted.

## Source and memory contract

The two generic functions count the selected bits in the half-open range [0, nbits). Each public wrapper zero-extends its generic u32 result to u64. The full-word loop reads each operand independently with the complete existing checked byte reader. The final word is read only when nbits has a nonzero remainder modulo 64, then masked after AND or ANDNOT.

Each stable input view must supply at least `8*ceil(nbits/64)` bytes. Exact and partial aliases are allowed because the source performs no writes and retains no view. Extra bytes are ignored. At nbits=0 neither pointer is read, even when null or inaccessible. Reached short views use the existing HIA checked-load trap; upstream C behavior on invalid pointers is outside the equivalence domain.

The proof covers the full u32 count range. Every count is at most nbits. Each required extent is at most 2^29 bytes and the highest possible checked byte offset is 2^29-1. The two existing private helper bodies are reused with only their declarations renamed. The complete four-region source provenance relation preserves both directions back to the single-weight source. The pair's four entry bodies are explicitly new implementations.

The eight selected Linux C definitions are copied in full from the pinned bitmap, bitops and bitsperlong sources. The native reference uses the original hweight code and declaration-only shims. Source-symbol remapping occurs outside those definitions.

## Fixed finite fixture

The fixture contains 1,680 records: 140 lengths and twelve independently specified pairs of patterns. It covers every tail width1..63, empty and full data, sparse and edge bits, complement pairs, padding-only data, exact aliases, one-byte overlaps, and counts65,536/65,537. Independent extra byte extents exercise both view lengths.

The ordinary data generator and separate per-bit oracle actually completed. The oracle checked all5,340,672 payload bits, including unused padding, and5,236,296 valid bits. Seven incorrect numeric formulas are rejected. The exact expected stdout is347,552 bytes over5,078 lines.

Both actual data scripts differ from their initial request pins by one final LF inserted during local file materialization. The requested sources, exact executed sources, original request, tool results and complete correction record are retained. No HIA or C reference was run during this data preparation.

## Planned original compilation and native observation

The candidate remains source-only. The finite plan calls the unchanged58c compiler twice on this one source, requires complete output equality and exact1,312-byte metadata, then performs one GCC14 build and one native command. A GCC version query is separately recorded.

The native harness plans20,160 ordinary export calls plus16 zero-length calls. The four exports are all entered directly. Thirty-two sequential forked controls separately require the checked HIA SIGILL trap for an independently short extent, including inaccessible zero-length pointers. Each child is waited and reaped. Thus20,176 calls are expected to return and20,208 total top-level attempts are planned; no returned-result count includes a trap.

Every ordinary case uses three guarded placements. Exact/partial alias placement applies to the union of the two independently sized views. All accessible pages are read-only during calls and compared with complete before snapshots after each return. The original C generic, dynamic-public and literal-public paths run on separate aligned copies.

The old graph reader rejects u32 parameters. Its new pair-specific version replaces one predicate only and admits exactly the four names with [readbuf,readbuf,u32], their distinct result widths, read/trap and contract1. Original ELF, symbol, name, relocation and metadata checks remain. This object has four exports and no imports or external CALL relocations; physical whole-text and metadata embedding will still be checked after GCC linking.

The original600-second session,120-second compiler/build,60-second native,128MiB whole physical budget and64MiB file caps remain. The exact runner and request must be frozen before execution. No compiler object, native result, kernel/allocator/guest activation or full Linux completion is claimed by this source packet.
