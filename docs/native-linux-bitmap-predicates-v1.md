# Bounded Linux bitmap predicates and weight

Status: immutable source draft; no HIA interpreter, project test, compiler, native call, or host process has run for this component. The existing range adapter and Shared27 collection remain separate tasks.

## Contract

The twelve exports implement empty, full, equal, intersects, subset and weight for explicit 32-bit and 64-bit Linux unsigned-long value profiles. All counts follow the original unsigned-int contract and are truncated to low32 from exact u64 carriers. The complete raw carrier remains observable in test records.

Unary exports accept a captured readonly view and one u64 count: ABI [6,1], three register words. Binary predicates accept one captured readonly pair, the count, and a complete-u64 byte offset of the right slice: ABI [6,1,1], four register words. The left slice starts at zero. Readonly slices may overlap. Results are u64; there is no mutable view, output allocation, or returned view. Effects are read and trap, mask 10. Expected metadata is 32 + 12 * 320 = 3872 bytes, to be verified from a future compiler result.

The entire unary capture must be at most 4096 bytes; an entire pair may be at most 8192 bytes. The cap check precedes zero-count success. After count normalization, zero yields 1 for empty/full/equal/subset and 0 for intersects/weight, with no byte load. A paired right offset is ignored on this zero path.

For nonzero count, each logical bitmap must contain the complete last Linux word: ceil(nbits / word_bits) * (word_bits / 8). The logical domain remains 32768 bits / 4096 bytes. Unary complete-word extent plus the 4096-byte capture cap implies that domain bound; binary entries explicitly reject larger counts before checking extent. A paired right offset is not truncated. It must be <= captured length, then the complete required extent must be <= length - right. All rejection decisions precede all byte loads. The exact rejection result is u64(-22) = 18446744073709551594, consistently with the existing bounded bitmap wrappers; an earlier tentative U64_MAX sketch was never frozen or executed.

All input bytes stay unchanged on every path. The scalar result observes only bits below normalized nbits. Unused tail bits, complete-word padding and arbitrary captured suffix bytes do not affect it.

## Fixed Linux evidence

The lock retains 36 complete selected files from gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, with 34 exact definition/macro spans. It includes all six public inline definitions in include/linux/bitmap.h, generic equal/intersects/subset/weight and BITMAP_WEIGHT in lib/bitmap.c, find_first_bit/find_first_zero_bit and FIND_FIRST_BIT, hweight_long plus complete software hweight32/hweight64 alternatives, width definitions, and memcmp for the constant aligned equality branch.

The C fast paths and generic branches agree on the logical result. The wrapper's complete-word admission is deliberately stricter than the byte-aligned memcmp path. This is a bounded value-equivalent leaf; it does not reproduce each upstream early exit, load count, architecture instruction, or Kconfig choice. The complete files form selected provenance, not a recursive build closure.

## HIA algorithm and source bounds

Boolean predicates scan complete logical bytes in one loop block and handle a final partial byte separately. OR accumulation preserves a nonzero witness; equality accumulates unsigned differences, which are zero exactly for equal byte values. Subset uses a - (a & b), equal to a & ~b for byte values. The partial byte is masked before accumulation.

Weight loads four bytes as one little-endian 32-bit chunk. The final chunk is masked to 1..32 valid bits before the standard software parallel population count. The 64-bit value profile is the same logical population over two 32-bit halves; its admission still requires complete 64-bit words. This avoids one loop iteration per bit while keeping the existing opcode and fuel budgets.

The source has 12 functions, 154 blocks, 844 instructions, 54437 ASCII bytes and exactly 1024 lines. No helper calls, stores, allocation, global registry changes or parser budget extensions are introduced. Every block contains <=16 instructions and every function <=32 blocks. The fixed compiler lock admits these source counts within its original 128/1536/8192 function/block/instruction limits.

For positive normalized count n, let q=floor(n/8), p=1 if n mod 8 != 0 else 0, and k=ceil(n/32). The exact static costs include terminals:

| Operation | Instructions | Blocks | Maximum instructions | Maximum blocks |
|---|---:|---:|---:|---:|
| empty | 36 + 6q + 8p | 7 + q + p | 24614 | 4103 |
| full | 37 + 7q + 9p | 7 + q + p | 28711 | 4103 |
| equal | 45 + 10q + 13p | 10 + q + p | 41008 | 4106 |
| intersects | 45 + 10q + 12p | 10 + q + p | 41007 | 4106 |
| subset | 45 + 11q + 13p | 10 + q + p | 45103 | 4106 |
| weight | 51 + 40k | 7 + 4k | 41011 | 4103 |

These are text-derived bounds, not executed measurements. They fit the unchanged 65536-instruction / 8192-block VM limits. The Boolean maximum instruction count occurs already at n=32761 due to the partial-byte branch. Weight reaches its maximum for every n from 32737 through 32768. Every shift amount is a fixed value below64 or a proven final-byte 1..7 / final-chunk 1..32.

## Independent source controls

The frozen oracle uses unbounded integer decoding, one logical-domain mask, integer set relations and bit_count. It shares no HIA byte loop or SWAR arithmetic. A separate per-bit enumerator in the controls supplies another check. The 192 literal rows preserve complete capture hex, original raw count, original complete right offset or None, expected scalar result, required extent and a label. Their facts were independently recomputed in JavaScript with integer masks and a separate bit enumeration; neither the Python oracle nor the HIA interpreter has been executed for this candidate.

The deterministic corpus declares 11316 rows: 865 for each unary export and 1021 for each paired export. It includes every first-byte value, 17 extent boundaries, raw high32 count aliases, overlapping right slices, high-u64 right offsets, zero and over-cap captures, seeded finite cases, and full 32768-bit captures. The literal matrix plans eight allocation offsets for 1536 records. This finite corpus is not exhaustive over all bitmaps.

Twenty controls retain raw carriers and complete captures, check all byte loads and complete allocation guards, and inspect every scalar block entry for selected traces. They test ignored tail bits and suffix bytes, Boolean/set identities, population-count complements, low32 aliases, right-offset nontruncation, exact maximum costs, strict Python carriers and every reachable block. Complement is used only as an input transformation; it is not an export.

There are 78 numeric HIA mutants with exact wrong-result witnesses, 12 checked-shift mutants, and 36 parser refusals. Strict observation tests distinguish int from bool/float, tuple events from lists, canonical hex from whitespace/uppercase alternatives, and empty list containers from dict/string/tuple aliases. Entire original buffers and both redzones remain observed for successful and refused paths.

The six planned original streams contain 11316 corpus, 1536 golden, 24492 property, 90 mutant, 36 parser-refusal and 784 Python/observer/pin-refusal rows. The expected source-only census is 37482 admitted calls, 37446 returns, and 127 parses. The 36 admitted exceptions consist of 12 instruction-fuel cases, 12 block-fuel cases and 12 checked shifts. Temporary test-local block limits are restored in finally; default 65536/8192 bounds never change. These numbers are derived from the test loops, not measured test outcomes. JSONL is written one original record at a time and hashed in full with 1 MiB reads without materializing an entire serialized stream.

## Complete lineage and qualification boundary

The direct HIA/VM/author template is the complete frozen bitmap-binary source draft. Its lineage reaches the previously qualified bulk/find-bit framework, but this candidate inherits no execution qualification from that draft. The controls have a complete inverse to the actual bitmap-range source-control parent. Six original controls helpers, five original VM helpers, two original oracle carrier helpers and eight original author helpers are byte-preserved.

The final VM adds only the already established scalar block-entry trace shape, excluding memoryviews from the trace. The earlier tuple-trace VM remains unexecuted history. The initial overlong SSA-prefix HIA draft is also preserved as unexecuted history; the final source compacted variable spellings to fit the unchanged 65536-byte / 1024-line parser limits.

The author binds 43 exact data inputs: 36 selected complete Linux files, one compiler lock, five complete parent fixtures and the literal table. Fourteen component paths bring the declared source inventory to 57. Whole HIA, VM, reference, author and controls inverses are included. No existing shared runner or source file is modified.

All source, documentation and data are frozen as a reviewable candidate. Preparation, source tests, compilation, native loading, native calls and guest execution remain unexecuted. An external bounded preparation/audit driver still needs to be reviewed and run by the root stage owner before any source PASS can be claimed. The scope remains this bounded Linux leaf; it grants no default runtime, privilege, allocator, scheduler or whole-kernel qualification.
