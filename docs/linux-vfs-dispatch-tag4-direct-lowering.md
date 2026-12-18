# Direct tag4 dispatch lowering

This source-only revision gives route 4 (preadv2/pwritev2) a direct call from the public dispatcher to its existing private leaf. It removes the same edge from group0; retaining that unreachable-by-value edge would still expose it to an ordinary call-graph stack analysis.

The revision changes two complete functions relative to b2fc66e40c3cf6b6fdf773c9a0ea9bf68dd6d03c. Twenty complete functions, all fifteen provider calls, the original normalization and all borrow/write/return behavior remain byte-identical. The full two-function inverse restores that baseline, and its preserved parent inverse restores f353cd7c91e2a376de177b3787416d5c3fcfa7d2. There are still 22 functions, 109 blocks and 51 statically checked call arities.

The public u64 selector admits 0..3 to group0, sends 4 directly to the unchanged positional_vectored2 leaf, keeps 5..9 and 10..14 in their old groups, and returns values above 14 unchanged. Group0 has only this caller. After its three equality tests, its final leaf can therefore only be route 3.

## Conditional stack estimates

Using the previously recorded source-cost hypothesis (600 + 16 per distinct typed SSA name, including block parameters), the tag4 pre-provider prefix changes from 3,200 to 2,048 bytes, saving another 1,152 bytes. Relative to the monolithic 6,496-byte prefix, the combined conditional saving is 4,448 bytes. The public frame grows by 160 bytes while group0 shrinks by 160, so the other group0 paths are unchanged; groups1/2 and the preparation phase grow by 160. The preparation/read-u64 peak is conditionally 6,872 bytes, below the old monolithic 7,496.

These are source-cost estimates, not compiled stack measurements. The new compiler output, linked image, Analyzer result and guest result remain null. The original actual stack failure remains FAIL. Compilation must use the dispatcher's original subviews toolchain; the separate disjoint/v8 providers retain their own original profiles.
