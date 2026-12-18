# Packed Linux bitmap range updates

`src/linux_bitmap_range_packed.hepta.in` implements set and clear of an arbitrary half-open bit range in HIA. The two public names are `native_linux_bitmap_set_packed` and `native_linux_bitmap_clear_packed`. Both accept one mutable borrowed byte buffer, a `u32` start and a `u32` count, and return a `u32` status.

## Contract and ownership

Bits are numbered least-significant first within each byte. A successful nonempty update changes exactly `[start, start + count)`; all earlier and later bytes and all unselected edge bits retain their original values. The destination needs only `ceil((start + count) / 8)` bytes and may be unaligned.

Zero count returns 0 before inspecting the buffer. For a nonempty range, count greater than INT_MAX or a widened sum greater than UINT_MAX returns 1. A short declared buffer returns 2 before any read or write. Every other admitted call returns 0 after the update. The sum and extent calculation use 64-bit arithmetic; the maximum admitted extent is 536,870,912 bytes. The largest admitted selected bit is UINT_MAX minus one.

The caller supplies a valid, stable, exclusively owned mutable view. Each byte update creates a read loan, loads the old byte, ends the loan, and then stores the masked result. No read loan remains live across a store or the loop backedge. This API provides ordinary exclusive updates; atomic or concurrent bitmap operations require separate implementation.

Linux's generic `__bitmap_set/clear` take a raw `unsigned long *`, unsigned start and signed length and return void. Its public wrappers also contain constant/alignment specializations. The HIA functions expose an explicit checked packed-buffer ABI with the corresponding selected-bit semantics on the admitted domain. Their status values, packed extent and type signature are recorded in `compatibility/linux-bitmap-range-packed-abi.json`.

## Actual qualification

Two calls to the retained 58c compiler produced the same 5,160-byte object, Git blob `e7650132ab28b28f1f639603eb8adad465839503`. The object has two complete typed exports, no imports, no external CALL relocations, a 3,680-byte text section and a 672-byte metadata section.

One GCC build and one native run then passed. The native result contains 23,424 public calls: 15,582 successes, 7,696 short-view rejections and 146 invalid-range rejections. It compares 126,092,416 bytes across complete writable mappings against an independent bit-at-a-time oracle. Ordinary tests cover 36 starts by 36 counts, both operations, three placements (including both guard-page edges and an unaligned address), and exact, extended and short extents. The observed page size is 4,096 bytes.

Additional checks cover zero-length null and inaccessible views, short inaccessible views, INT_MAX counts, the accepted UINT_MAX sum and its adjacent rejected sum. The largest ordinary accepted end is 131,074, requiring 16,385 bytes. Arithmetic reasoning and small-view rejection cover the upper admitted domain; a successful 512 MiB update was not executed.

Both original compiler commands, the GCC command and the native command returned zero with empty stderr. The native wrapper reported no remaining owned children and required no cleanup signals or reaps. GCC and selected source helpers are pinned; this is not a hermetic host-library qualification.

## Evidence and remaining integration

Complete source, methods, reports, streams and generated objects are preserved under `validation/linux-bitmap-range-packed-native-8180/`. The independent source review is under `validation/linux-bitmap-range-packed-source-8180/`; it contributed three INT_MAX boundary cases before the first native run.

The implementation and native behavior are qualified at the documented HIA boundary. Kernel consumer activation, the raw Linux C ABI, concurrent/atomic updates, and whole-Linux acceptance remain separate open work.
