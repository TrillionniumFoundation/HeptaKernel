# Independent source argument: paired Linux bitmap weights

This review is bound to HIA source 07a84b3d14dd1a7de6a3e6171c73d6d074db9c41, the 45-entry source packet 32c625a9af5420d37038d89fa0329a178e0f38fd, and the complete C definitions from gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. It is a source and saved-data qualification. It does not report original compilation, native entries, a linked object, or kernel execution.

## Public and generic results

The complete fixed lib/bitmap.c definitions return unsigned int for __bitmap_weight_and and __bitmap_weight_andnot. The fixed public bitmap.h definitions return unsigned long. Under the explicit x86-64 LP64 data model those widths are 32 and 64 bits respectively. The HIA generic functions return u32; the public wrappers call the matching generic and convert its nonnegative u32 value to u64. This conversion is exact, including UINT32_MAX.

Two readbuf values occupy four pointer/length lanes and nbits occupies the fifth lane. No raw three-argument Linux pointer ABI equivalence is asserted. All four functions retain the count as u32 on input, and metadata independently reconstructed from the source has parameters [6,6,3], results 3/3/1/1, effects 10, contract 1, four exports and no imports.

## Full-domain partition, arithmetic, and termination

Let N be any u32 value. Write N=64q+r, with 0<=r<64. The generic loop visits word indices 0 through q-1. At each loop entry its accumulated count equals the cardinality of selected valid positions in [0,64i). The AND function selects the intersection of the left and right sets. ANDNOT selects the left set minus the right set; complementing the right u64 with XOR UINT64_MAX is exactly that operation within a word.

Each full contribution is at most 64. The loop invariant gives count<=64i, hence after the final full word count<=64q<=N. If r is nonzero, the source reads word q from both views and masks the selected result with (1<<r)-1. Its contribution is at most r. The complete result is therefore <=64q+r=N<=UINT32_MAX. Both u32 wrap additions are exact on this admitted domain; the result has no narrowing overflow. Public conversion does not change it.

For every u32 N, q<=67108863. A full-word or reached tail read at index i accesses byte offsets 8i through 8i+7. The largest required extent of either view is 536870912 bytes; the largest accessed offset is 536870911. The shift i<<3, cast to usize, and addition of byte lane 0..7 therefore fit the fixed 64-bit address arithmetic. The byte reader shifts an 8-bit value by 0,8,...,56. Even if a checked shift also enforces representable value rather than just a valid shift count, every shifted value fits u64. The tail constructs 1<<r only for 1<=r<=63, so it also fits. No zero-width or width-64 tail shift is reached.

The index increases from zero toward finite q. The helper byte loop has exactly eight iterations. The Kernighan helper takes x&(x-1) only when x is nonzero; it decreases the set-bit cardinality by one and completes after at most 64 iterations. These are mathematical arguments over the full u32 domain. The review's 64 residue-endpoint checks confirm the arithmetic constants and do not replace those invariants.

## Independent capacities, aliases, and zero

Every left read receives the original left view, and every right read receives the original right view. No length is borrowed from the other operand. The exact old byte-reader body is reused with only its declaration name changed. Its one buffer.load is reached with that operand's own checked view. There are no stores, allocation, retained views or returned resource values.

Both views must be live and stable and each independently contain 8*ceil(N/64) bytes. Exact and partial overlap are permitted under that read-only contract. A concurrent writer or atomic snapshot semantics is outside the contract. N=0 takes the empty full loop and empty tail, returning zero before any byte load from either view, including null or inaccessible pointers with zero lengths.

Malformed HIA views are not equated to invalid Linux C pointers. A reached out-of-bounds HIA byte load must use the original checked-load trap. The source's left-before-right evaluation is valid for the stable, valid C domain; no deterministic upstream invalid-pointer read order is asserted.

## Complete provenance and compiler-facing structure

The four complete source contexts reverse exactly to the frozen single-weight source e1d091e162c5632fcd1a60e2b2f229aaa608c0ee. The replaced public region is explicitly new, not claimed equivalent to the old single-input API. Both private helpers are complete original bodies with only their function declarations renamed.

The inert independent text checker finds six functions, 22 reachable blocks, 94 typed instructions, 14 internal call sites, zero imports/external calls, one byte-load site, zero stores and an acyclic call graph. All names are unique within each function, all operands are defined in their current block, and branch/call argument types and function effects agree. The largest function ABI uses five machine words. There are no extra blank separators rejected by the original scanner. These text checks are not original compiler acceptance.

Eight complete upstream C fragments, including the macro and both generic/public definitions, occur byte-for-byte in the full fixed source copies. Their ordered concatenation exactly gives the selected header. The native reference retains original hweight code and uses only declaration/registration shims and outside-the-fragment symbol renaming.

The specialized graph reader changes one complete predicate. It accepts exactly the four names and their [6,6,3]/3-or-1/10/1 combinations. The complete inverse recovers the original reader, and eight other full definitions are unchanged. The original ELF section, symbol, metadata padding, symbol-index, export-span and relocation checks remain. The exact expected 1312-byte metadata, including every zero and symbol index 2..5, was independently reconstructed and matched in full. It is an expectation, not an observed object.

## Independent finite-data and harness review

The complete 721360-byte fixture was read and independently checked against all 140 lengths and twelve pattern recipes. All 5340672 payload bits, including ignored padding, and all 5236296 valid operand bits agree. Every row's two full identities, FNV-1a values, mode, independent extra lengths, AND count and ANDNOT count agree with the original plan. The exact alias and one-byte-overlap byte compatibility conditions hold for every corresponding row. Seven specified incorrect arithmetic results are distinguished by the fixture.

The independent expected output matches all 347552 bytes and 5078 lines. Its 20176 returned entries and 32 expected trap entries remain plans. No native output is substituted by the authored expected output.

The entire C harness was read. It invokes all four exports at three guarded placements, separately aligns copied C-reference words, and compares generic, volatile dynamic-public and literal-public routes. All 130 literal cases for lengths 0..64 use the correct function and count. Exact/partial aliases use one mapping sized for the full union of both logical views. The source protects every accessible page read-only and snapshots/compares the full accessible capacity.

The 24 logical-short controls independently reduce either length for N=1,64,65. Eight more use an inaccessible zero-length view on either side. Each of the 32 controls forks one child, flushes before forking, waits through EINTR, and requires SIGILL; a returned result or SIGSEGV rejects. The outer original process supervisor, including RLIMIT_CORE=0 and the 60-second native deadline, remains a requirement of the future runner. The frozen source packet does not contain that runner and cannot qualify its eventual process/custody implementation.

Two executed ordinary-data script identities differ from their original requests by exactly one final LF each. Both requested and actual source bodies, the complete relations and original tool results are preserved. No rerun was used to hide the difference. This review independently read the actual saved data and did not execute either authored script.

## Qualification boundary

There is no blocking source or saved-fixture finding. The original compiler, original metadata reader, C reference, linked HIA object and native harness were not invoked by this review. The future exact runner, typed negative controls, command receipts, whole-budget accounting, complete output archive and actual object/native identities remain unqualified. No Linux allocator, kernel, guest, SMP or full-kernel completion claim follows from this source review.
