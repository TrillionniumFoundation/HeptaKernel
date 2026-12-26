# HIA owner unit: bounded basic-block repair

The legacy f2 start block has 66 assignments against an unchanged limit of 64. The new source inserts one jump and one block declaration after topok, turning that block into 12 and 54 assignments. All original instructions and the final branch retain their order. The complete 258-byte insertion at byte 6494 can be removed to recover the full parent exactly.

## State and effects

The new block receives the original six u64 inputs, five u64 constants and topok:bool. These 12 identity bindings cover all 55 cross-block uses. All 26 other functions, public signatures, exports and call sites remain byte-identical. The inserted jump has no memory operation or other effect; every original side effect remains after the original condition. This preserves the same wrapped intermediate arithmetic for full-width inputs.

## Independent review

Root reproduced the entire independent 14,496-check result, including 13,897 type/SSA checks. The author transformer was inert input. No earlier f26 event campaign, raw reader, compiler or HIA subject was rerun.

| Metric | Parent | Repaired source |
| --- | ---: | ---: |
| Functions | 27 | 27 |
| Blocks | 269 | 270 |
| IR including terminators | 1904 | 1905 |
| Maximum assignments per block | 66 | 54 |
| Maximum physical parameter words | 11 | 12 |
| Conservative f2 IR | 299 | 300 |
| Conservative f2 blocks | 35 | 36 |
| f2 call depth | 2 | 2 |

The entire source now meets the unchanged 64-assignment and 16-word structural limits. No internal function calls f2, so every other closure is unchanged; f26 remains at 1132 IR, 183 blocks and four frames. This closes the source-structure violation. Actual compilation, machine verification and execution, physical ownership, IRQ/IRET completion and default adoption remain separate qualifications. Whole-Linux coverage is unchanged.
