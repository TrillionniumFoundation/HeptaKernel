# Bounded bitmap_pos_to_ord source candidate

Status: UNEXECUTED. This isolated component has no SOURCE, compiler or native qualification.

## Pinned Linux behavior

The complete static helper in Linux lib/bitmap.c at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d returns -1 if pos is outside nbits or its bit is clear; otherwise it returns bitmap_weight(buf, pos). The rank counts strictly lower positions. This exposes the internal helper through two new bounded HIA exports; it does not claim an upstream exported C symbol.

The exact31-file semantic data closure and29 complete definition regions are in compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json. Whole files, fixed line locations, SHA256 and Git identities are retained. It is a numeric semantic closure, not a Linux translation-unit/Kbuild closure.

## ABI and domain

Each export has [6,1,1] parameters: one readonly byte view and two raw-u64 carriers, four physical words, effect10, a u64 result and no output argument. Both raw scalars are preserved and normalize independently to low32. The complete capture is limited to4096 bytes and nbits to32768. For pos>=nbits the original no-read short circuit remains valid even with an empty capture. For an in-range pos only the complete target profile word must fit; later unaccessed words are not required.

The target word is read completely before testing the bit. A clear target returns -1 after only those4 or8 bytes. A set target at pos0 returns0. Otherwise the complete qualified32-bit SWAR arithmetic tail counts the prefix in4-byte lanes and masks the last lane. Both word profiles preserve every byte, including uncounted logical and allocation tails. Readonly aliases and all eight allocation alignments are tested; this is not a writable-overlap interface.

Linux int -1 is sign-extended as18446744073709551615. Domain refusal EINVAL(-22) is18446744073709551594. The two outcomes are distinct and cannot share a refusal flag. Resident little-endian unaligned byte loads are a documented HIA extension; atomic/volatile synchronization and concurrent mutation are outside the declared domain.

## Static compiler and execution bounds

The candidate contains2 functions,38 blocks,250 instructions,48 typed edges and no stores/calls/imports. Maximum block arity is15 typed/16 physical, and maximum block instruction count is16. No compiler or VM limit changes are made. Existing65536 instruction/8192 block budgets remain fixed.

For k=ceil(pos/32)>0, admitted set-bit rank costs are104+45k instructions and15+4k blocks for32-bit words;144+45k and19+4k for64-bit words. Maxima are46184/4111 and46224/4115. The target loop consumes exactly4 or8 iterations; the prefix loop consumes at most1024. Refusal and short-circuit paths have separately proved counts. See static-cost-proof.json.

## Evidence plan

The finite deterministic corpus has5316 complete original cases. Its wide raw words, labels and intentional duplicates remain intact. Independent128 literal rows are checked by a whole-integer oracle and an independent per-bit reference, each at all eight offsets. Twenty controls cover source identities, full parent inverses, compiler caps, short circuits, rank exclusion, high aliases, extent/refusal ordering, readonly complete roots, worst-case cost, SWAR boundaries, typed/fuel errors, semantic mutants, parser refusals, basis vectors, strict observer rejection and complete counter census.

All prospective execution results remain pending. Pure JavaScript construction/static analysis is not HIA, VM, C or native execution. The actual Cut47 SOURCE20 lineage supplies preserved interpreter/I/O routines, and the actually published repaired predicate source supplies the exact weight32 arithmetic tail. Neither parent's success qualifies this new tuple. Shared runtime/compiler files and main remain unchanged.
