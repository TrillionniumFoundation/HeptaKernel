# Bounded Linux bitmap_weight_and core

Status: H0 candidate. No HIA interpreter, compiler, native library, guest or producer has run for this module. All execution and main publication remain owned by the root task.

## Operation and capture

The exports native_linux_bitmap_weight_and32_v1 and native_linux_bitmap_weight_and64_v1 accept one readonly byte arena, a complete raw-u64 nbits carrier, and a complete raw-u64 right_offset carrier. ABI[6,1,1] uses four physical argument words, returns one u64 and has effect mask10. There is no mutable/output root. The32/64 distinction models Linux unsigned-long values, not two executed machine architectures.

The left const bitmap starts at byte0. The right starts at right_offset in the same arena. Any admitted overlap, including complete alias, is allowed. Checked byte loads retain the qualified Predicates little-endian unaligned numeric extension; this does not claim that arbitrary unaligned C pointers are valid.

Admission preserves the complete paired Predicates order: first require full capture length<=8192; normalize nbits low32; return0 without loads or extent/right checks when zero; otherwise require nbits<=32768, complete left32/64-bit-word extent, full raw-u64 right<=length, and the same extent<=length-right. Right is never truncated low32. Domain refusal is18446744073709551594, the u64 encoding of -22. Success is the population of left & right over bits0..nbits-1, in0..32768. This count is distinct from the Boolean returned by bitmap_and.

## Original Linux

The lock retains all36 complete files from the qualified Predicates closure,214551 bytes, at gregkh/linux commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. This conservative closure is not claimed minimal. Active functions are bitmap_weight_and and __bitmap_weight_and. BITMAP_WEIGHT counts full words and one masked partial word; zero visits no input word.

The selected full declarations, macro bodies, integer-width definitions, and software population definitions are retained with exact source lines and identities. The complete original parent lock remains available. No bitremap, find_nth, pos_to_ord, mutable operation, allocation, device or scheduler dependency is added.

## Complete derivation and exact budget

The entire53433-byte qualified Predicates HIA is preserved. Thirteen whole-source edits produce the new19535-byte module: one exports-list replacement, removal of10 unrelated donor bodies in the derived file, and two complete weight-body replacements. The original repository file is not edited. Every intermediate identity and byte offset is retained; the inverse restores all original bytes.

Each new function retains the complete paired-intersects admission prefix except its export name, and the full14-instruction donor SWAR arithmetic. Four paired-byte load blocks zero-extend both bytes to u64, AND them, and assemble a little-endian32-bit chunk. The final logical chunk is masked before counting.

Right offset replaces the old carried step, keeping15 typed/16 physical block parameters. The existing last-chunk branch proves whether another chunk exists. Nonlast accumulation advances by4 and jumps directly; the last path counts and returns. No domain or global budget changes.

The new source has2 functions,38 blocks,278 static instructions,323 lines. Each function has19 blocks; each block has<=16 instructions. For positive nbits and k=ceil(nbits/32), exact cost is51+63*k instructions,9+6*k blocks and8*k byte loads, with zero stores/calls. At32768 bits the maximum is64563 instructions and6153 blocks:973 instructions and2039 blocks below the unchanged65536/8192 caps. One active frame,32 blocks/function,16 instructions/block,16 typed/physical parameters,65536 source bytes and1024 lines remain fixed. Every normalized positive count was checked arithmetically in both profiles. This is static text/mathematical verification, not HIA execution.

## Semantic controls

The ordered220-row corpus has110 rows/profile and44 literal expectations. It covers zero/high carriers, capture-first refusal, full right offsets, short extents, alias/partial overlap, poisoned tails, profile extent differences and32768-bit maxima. Raw-u64 values use exact canonical decimal strings.

Three pure data models agree: bit-by-bit intersection count, an independently admitted whole32/64-bit-word model, and the preserved32-bit SWAR arithmetic. Additional checks cover all65536 byte pairs, all65536 low16-bit SWAR values and320 full-width tail-mask vectors. Twenty malformed-input capsules retain exact rejected text. Duplicate keys, unknown fields, unsafe/non-integer numeric tokens, malformed bytes, wrong entries and wrong ordinals are rejected; rows are not deduplicated or reordered.

The source, ABI, static proof and corpus are ready for independent review. Python/HIA source qualification, dispatchable requests and native execution are separate later tasks. Parent Predicates R2 execution is ancestry only. Bitremap work is not modified. Full-Linux acceptance remains HOLD and default-runtime integration remains false.
