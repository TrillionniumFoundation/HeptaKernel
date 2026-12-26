# Checkpoint 252: complete-unit basic-block limit

The source is `src/x86_owner_block_split_v1.hepta`. Its single 258-byte insertion after f2 topok creates an unconditional jump to split_geometry. The original 66 assignments become 12 and 54 assignments without changing their order or the final condition. The 12 exact typed bindings cover all 55 cross-block uses. All 26 other functions, public signatures, exports, calls and preexisting effects remain unchanged.

The four-role independent checker is mapped with its full input index and expected result. Root called it once and compared the entire 14,496-check body, including 13,897 type/SSA checks. The author transform remained inert during the independent review; no parent semantic campaign or raw reader was repeated.

The complete unit has 270 blocks and 1905 IR. Maximum assignments per block are 54 and maximum physical parameter words are 12, within the unchanged 64 and 16 limits. The conservative f2 closure adds exactly one IR and one block (300/36/2 frames); f26 remains 1132/183/4. This is a static structural repair. Actual compilation, verification, execution, default adoption and full Linux completion remain separate.
