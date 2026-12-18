# Packed bitmap copy and complement

Three HIA exports provide copy with tail normalization, complement into a disjoint destination, and complement in place. They operate on packed bytes with least-significant-bit numbering and return a checked status. Source: `src/linux_bitmap_copy_complement_packed.hepta.in`. Exact signatures: `compatibility/linux-bitmap-copy-complement-packed-abi.json`.

## Behavior

Zero bits returns 0 before inspecting either view. A nonempty operation needs `ceil(nbits/8)` destination bytes and, for copy entries, the same source extent. Status 2 rejects a short view before any load or store. All u32 bit counts use widened arithmetic; the maximum extent is 536,870,912 bytes.

Success writes only the packed extent, clears unused high bits in the final byte and preserves extra capacity. Copies preserve the entire source and require disjoint nonempty source/destination views. In-place complement takes one exclusive mutable view and ends every read loan before writing.

The meaningful-bit operations correspond to the pinned Linux copy/complement functions. Generic Linux complement also complements whole-word padding. These adapters explicitly normalize packed padding and expose a separate borrowed-buffer/status ABI.

## Actual verification

Two original 58c compiler calls produced the same 8,248-byte object `02fa8ddd04417dc69657a425773340173fd649ad`. One GCC build and one native run returned zero with empty stderr and no remaining owned children. The object has three exports, no imports or external relocations, 6,352 bytes of text and 992 bytes of metadata.

The independent C bit oracle passed **40,703 public calls**: **24,162 successes** and **16,541 short-view rejections**. The ordinary matrix uses 142 bit counts, three patterns, three source/destination placements, exact/extended/short views and separate in-place cases. It also exhausts all 256 byte values for each of eight tail widths across all three exports.

Complete writable source and destination bodies are compared after each ordinary call: **278,906,688 bytes** on the observed 4,096-byte-page host. Zero-length null/inaccessible views, inaccessible short views and counts near UINT32_MAX are separately exercised. The largest ordinary successful count is 65,537; upper-domain checks do not claim a successful full 512 MiB allocation.

## Evidence and integration

`validation/linux-bitmap-copy-complement-native-8180/` retains source, methods, exact method changes, reports, objects, streams and original launch/terminal receipts. Existing original compiler qualification is reused. The first C draft received a formatting-only line break before any GCC/native execution; neither successful HIA compile was repeated.

Raw Linux ABI integration, kernel call sites, atomic updates and whole-system acceptance remain open.
