# Reviewed signed32 stack alternate real common caller

This compares the existing independently reviewed alternate source/object `5d00c70c…`/`26d50e74…` (not a new algorithm), exact baseline HIA, and original C on the same prior 908-row transcript. Linked objects are independently rebuilt twice with identical byte output; all O0/O2/UBSan C reference and alternate correctness profiles, full output/tail/canary checks and refusal/trivial conditions pass. Existing alternate semantic and six consistent conservative stack passes are pinned by receipt `0fe8ccfbb0a6d57bc1120314a5c6ebb638bf6faf28eadd5620af05853f7eea86`.

Each round times 43,584 checked calls. Paired whole-sweep median ratios (candidate/reference):

| comparison | A | B |
| --- | ---: | ---: |
| Stack alternate / old HIA | 0.488 (0.366–0.527) | 0.553 (0.474–0.687) |
| Stack alternate / original C O2 | 7.249 (3.020–11.611) | 10.230 (8.110–13.179) |
| Old HIA / original C O2 | 19.683 | 17.973 |

All eight alternate-vs-old pairs favor alternate; still slower than C for every paired block. Original strict subtraction comparator UBSan diagnostic retained. Timings are from anonymous local numeric arrays and include clock overhead; they do not establish a Linux kernel performance result. A `9fcddefcfd2d3e101d1402a43cf23978d29715b4ec78875801d1ec218cde429b`, B `c48d34a6da7ef4fe69c1081fa9a811ead58c92b42c550d7028c56c7594813289`.
