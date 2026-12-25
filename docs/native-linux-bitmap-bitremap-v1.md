# Bounded Linux bitmap_bitremap HIA source candidate

Status: **UNEXECUTED**. This isolated component supplies two public numeric word profiles. Static source inspection, independent integer facts, complete text inverses and finite corpus enumeration do not qualify a compiler, machine-code image, HOST campaign or kernel runtime. SOURCE20 must run on the complete frozen 65-file input tuple before later stages are considered.

## Exact pinned Linux contract

The source lock preserves 35 complete files and 43 exact definition regions from gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. In lib/bitmap.c, bitmap_bitremap first computes bitmap_weight(new, bits), then bitmap_pos_to_ord(old, oldbit, bits). Only after both calls does it return oldbit when the old ordinal is negative or the new weight is zero. Otherwise it selects find_nth_bit(new, bits, n % w). The lock includes the real find_nth_bit, FIND_NTH_BIT and fns dependencies; bitmap_ord_to_pos is not an invented replacement.

Both C int inputs preserve their original u64 carriers and normalize independently to low32. A returned oldbit is sign-extended from signed32 to its u64 encoding. Thus an admitted identity oldbit of -22 has the same encoded value as EINVAL; every observation carries a separate admission flag and refusal reason.

Each complete stable readonly capture is at most 4096 bytes. The signed count is in 0..32768. Full capture caps precede zero-count handling. Negative counts and larger counts are outside this bounded projection. Negative oldbit remains an admitted identity after the new weight phase.

New input must contain ceil(bits / W) * (W / 8) bytes. If the normalized old position is inside the logical count, old input must contain the complete profile word containing that position. A shorter old suffix is permitted; a set target bit requires the strict old prefix rank even when the new weight is zero. The target bit itself is excluded from that rank. New weight and nth selection mask the logical tail; unrelated padding is preserved.

All bytes and both complete external guard regions remain unchanged on success and refusal. The two readonly arguments may duplicate or alias stable storage. This is a little-endian captured-value projection with checked byte loads, not a claim about concurrent, volatile or unaligned C pointer execution. Full-word extent preconditions are preserved while the optimized weight scan loads only logically relevant bytes.

## HIA and fixed resource limits

Exports native_linux_bitmap_bitremap32_v1 and native_linux_bitmap_bitremap64_v1 have [6,6,1,1] parameters: two readonly views and two raw u64 scalars, six public physical words, u64 result, effect mask 10 and no mutable output. ABI metadata is 672 bytes.

The complete HIA has seven functions, 73 blocks and 456 IR instructions. It uses at most 14 typed / 16 physical block parameters, 16 instructions per block and 28 blocks per function. Its acyclic graph has at most four active frames and a single shared transitive fuel account. No allocation or store is added. The existing 65,536 instruction and 8,192 block budgets and compiler limits remain unchanged.

The new weight pass summarizes 32 groups of 128 bytes into eight scalar words, with four 13-bit counts per word. Each lane is at most 1024; four-lane sums are at most 4096, strictly below 8191. Reduction modulo 8191 recovers the sum without cross-lane overflow. Complete 16-byte count chunks avoid an instruction-heavy loop per byte. The independent proof checks all 256 byte-popcount products and masks without u64 overflow. Nth selection visits the selected summary group and rescans at most 128 bytes.

| Profile | Maximum instructions | Maximum blocks | Maximum byte loads |
| --- | ---: | ---: | ---: |
| 32-bit unsigned long | 64,878 | 4,651 | 8,324 |
| 64-bit unsigned long | 64,910 | 4,655 | 8,328 |

These are independent coordinate upper bounds. The proof lists a separate concrete full-input witness for each metric; it does not claim that all coordinates of an upper-bound record occur together. Exact actual path visits, load order and counters are required by the source controls. The first naive composition exceeded the existing budgets and remains an unexecuted research ancestor.

## Frozen source tests and inputs

The finite corpus has 4,554 cases, 2,277 per export. It retains all original labels, duplicates, both captures, all high scalar bits and a separate ordinal. Its families include grid, one-hot, alternating, modulo, high-carrier aliases, dense and padding-only tails, deterministic LCG, boundaries, identical readonly captures and intentional duplicate rows. No refusal capture is shortened.

There are 128 complete eleven-field literal tuples: entry, label, both full captures, both original u64 words, result, admission, reason and both required extents. They are checked at all eight offsets. The source oracle uses whole integers and clear-lowest-bit selection; a second per-bit model is independent of HIA parsing and execution.

Twenty unittest methods retain six complete observation streams. Planned rows are 4554 corpus, 1024 goldens, 1396 properties, 36 semantic mutants, 32 parser refusals and 441 Python/observer/pin refusals. The semantic plan contains 32 normally returning wrong-value witnesses, two checked-shift exceptions and two checked-remainder exceptions. Four additional controlled fuel exceptions make eight nonreturns. Expected source counters are 69 parses, 7014 calls and 7006 returns. Nonreturn IR/block/load contributions are explicitly 1294/268/2. These numbers are static expectations until the frozen suite is actually executed.

The strict observer verifies every original raw word, both complete payloads and guarded roots, exact integer types (excluding bool and float substitutes), ordered function/root/index/value loads, zero stores, exact block visits, optional complete typed traces and all counter deltas. A full new weight phase must precede old-target loads and rank, and all rank loads precede the selected new-byte rescan.

The static eight-offset size census describes a later native campaign only: 36,432 planned calls and 24,935,296 bytes of single-state complete guarded roots, or 49,870,592 bytes for before/after states. No such machine calls have occurred.

## Lineage and boundaries

The direct full source-text parents are the actually qualified bitmap_pos_to_ord source files; their original HIA, typed interpreter, reference, cases, author, controls, ABI and Linux lock are included as complete fixtures. Eight whole-text transformations recover both directions. Immutable parent material is not edited. The selected byte-popcount and packed-summary mathematics is documented separately. The ordinary shared native runner, its registry, compiler defaults and runtime behavior are unchanged.

Only standard-library preparation and a separately released source interpreter/control stage are planned. No privileged, guest, allocator, default-runtime or ownership-adoption path is part of this component. The full kernel objective remains broader than this bounded leaf.
