# Anonymous supplied rank: original present-only cost sensitivity

This measurement isolates the original present-rank rows from the earlier full-corpus cost (which remains intact). The full original transcript is independently hash checked before filtering. Exact subset: 8,256 unchanged parity rows, 36,270 original low-rank present, 18,836 original high-rank present, in original order within each. Old/prior-prefix/parallel/C four arms loaded in one process; complete seven-export native graphs, original provider and strict gate before use. All 24 arm permutations, balanced three-stratum position, all results checked. Two rounds each 6,082,752 timed and 253,448 preflight calls.

| Present-only group | Prior-prefix / parallel | Original HIA / parallel | Parallel / C |
|---|---:|---:|---:|
| Low rank present | 1.005 / .941 | .926 / .874 | 15.018 / 16.288 |
| High rank present | 1.342 / 1.273 | 1.974 / 1.973 | 6.337 / 7.014 |

High-group improvement over prior prefix remains favorable 23/24 and 21/24 blocks; original low-present group retains a cost regression vs original HIA in this subset, and original C still wins both. A descriptive weighting by the actual two original present-group row counts and their measured median times yields old/parallel 1.353/1.356, prior-prefix/parallel 1.142/1.103, parallel/C approximately 9.82/9.95. This weighting is not a new measured aggregate or a stock bitmap/user kernel distribution. The previous full corpus with all absent cases remains the separate full original verification and cost source. No default selection or FNS32 HOLD invocation.
