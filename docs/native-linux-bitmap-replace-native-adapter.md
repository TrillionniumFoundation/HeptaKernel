# Bounded Linux bitmap_replace ordinary native adapter

This candidate adds a data adapter and 16 data controls to the immutable source53 tuple. The new 64-input tuple's PREP, SOURCE16, and BUILD/HOST/SAVED phases remain unexecuted. The original source's SOURCE20 result and the Cut donor's completed SOURCE16 are separate qualifications; neither executes this adapter or its private machine campaign.

## Complete ABI and memory contract

The two exports are `native_linux_bitmap_replace32_v1` and `native_linux_bitmap_replace64_v1`. Their word widths are numerical profiles. They use one mutable arena and three scalar words, parameter codes `[7,1,1,1]`, five physical register words, result code 1, effects 14, and two metadata records totaling 672 bytes. There are no imports. This is an ordinary bounded function interface, with no default runtime integration.

The first offset carrier packs destination in low32 and old in high32. The second packs new in low32 and mask in high32. Both carriers remain full unsigned 64-bit integers; every offset half is meaningful. The raw count also remains a full unsigned 64-bit value, and only its low32 bits determine the Linux unsigned-int count.

One captured arena may contain four overlapping regions, including exact and partial aliases. Its maximum is 16,384 bytes. Each complete logical prefix is at most 4,096 bytes; the count is bounded by 32,768 bits. Arena size is checked before zero-count admission. Zero count succeeds without memory access and ignores the offsets. Nonzero calls validate all four complete rounded word extents before the first load or store.

Each ascending word reads all three current source words and computes every destination byte before any byte of that word is written. The next word observes the resulting arena. The controls distinguish this behavior from both a global source snapshot and immediate byte-by-byte writes. The final padded word is completely processed, without an nbits tail mask. Bytes outside the complete destination prefix stay unchanged. A refused call returns encoded EINVAL and preserves the full arena and all guards.

The captured-byte mapping is explicitly little-endian and supports subword offsets. It does not claim portable unaligned C unsigned-long accesses or a different machine ABI.

## Finite campaign and independent data controls

The original corpus contributes 3,328 rows, 1,664 per export, in its exact order. Stable ordinal IDs preserve every original label and all three full raw-u64 words. There are 3,328 distinct labels; the adapter also has explicit duplicate-label controls and never deduplicates input rows.

Eight external alignment offsets yield a plan of 26,624 calls and 26,624 complete single roots. The independent census predicts 23,432 successes and 3,192 refusals. The complete single-state arena-plus-guard span is 4,582,880 bytes, including 2,785,760 payload bytes and 1,797,120 guard bytes. Complete before/after roots occupy 9,165,760 bytes. These are data plans, not native execution results.

All 128 original nine-field literals are consumed in full, including labels, both packed carriers, raw count, exact status, optional extent, and complete output bytes. Their 108 successes and 20 refusals are each exercised at all eight offsets, yielding 1,024 planned golden records. An independent bit-selection model reads a whole word before writing and compares the entire arena against the immutable whole-integer model.

The controls also retain complete source and ABI identities, raw count aliases, all four full-width offset halves, cap-before-zero and full-prefix refusal order, word-local and cross-word overlap witnesses, strict clone ownership, malformed oracle tuple rejection, and private registration inverses. The strict record matrix plans 75 synthetic record refusals and 78 JSON mutations for each of two exports and two status classes, totaling 312 current-native-validator refusals. Bool and float carriers, truncated u64 values, malformed containers, canonical hex, every guard and full variable root are checked.

## Source closure and private proposal

There are 42 author data pins; 23 are complete pinned Linux files. All 53 original source bytes are retained unchanged. The eleven added paths contain the adapter, controls, this guide, complete donor adapter/control fixtures, full inverse proofs, the private runner proposal and fixture, and the unchanged shared27 and static-validator fixtures.

The direct adapter and controls donor is the actual Cut adapter58. The private fixture has a complete four-edit inverse to the shared27 production runner and a separate four-edit inverse to the complete Cut private donor. The donor is itself restored from the complete shared27 fixture and its original four edits. All 36 machine functions, GuardedRoot, and the strict observation validator remain byte-for-byte equal; only the component registry, corpus route, author-data route, and eight-offset private route differ. The live shared runner and its registration are untouched.

The 12 retained control helpers and original pin-reader body stay complete. The prospective SOURCE16 imports exactly the adapter, original cases, original reference, and controls. Original source20 tests and the HIA interpreter are treated as immutable data and are not rerun. Planned preparation uses 1 GiB / 300 seconds, and planned SOURCE16 uses 1 GiB / 1,200 seconds, nice 10 and explicit empty stdin. Compiler typed and physical limits remain 16; the underlying HIA maxima are 15 typed / 16 physical, and its original 65,536 / 8,192 VM fuel limits remain unchanged.

This candidate does not grant native, kernel, guest, privileged, ownership, allocation, synchronization, device, or default-runtime qualification. Every later stage needs its own root review and release.
