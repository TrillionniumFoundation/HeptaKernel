# Six draft branches: changed-path overlap

The six immutable PR head snapshots contained 8,899 distinct changed paths (8,881 single-PR paths, 17 present in two PRs, and one present in four). The connector returned the complete reported filename count for each PR, with unchanged heads before and after enumeration. All 18 overlapping paths have identical Git blob SHA and mode at those heads, including all seven overlapping `src` paths. This removes observed same-path content divergence for this snapshot only. It does not establish a conflict-free integration against main, cross-file compatibility, or any execution or CI acceptance. No merge or production change was made.

The exact heads, counts, pairwise overlap and Git tree entries are in `receipt.json`.
