# Exact finite age-state bound under ordinary bounded sampling jitter

The previous uniform strict-monotone rank-lag bound does not extend to even small nonuniform supplied increments. Consider the original copied min/max numerical filter with strictly increasing values for min (strictly decreasing for max), sample time increments in {1,2}, and fixed windows W in {8,16,32}. Retained timestamps are ordered and actual ages fit in W; compared elapsed durations are at most W+2 and therefore no u32 alias. No real clock, data stream, task, network or kernel state is read.

Since values are strictly monotone in time opposite to new-best updates, value comparisons cannot replace an earlier retained pair with a newer distinct-time pair. Ties occur only when retained slots contain copies of the same sample. The next original copied update therefore depends only on the three prior ages (a,b,c) and supplied d in {1,2}. Increment all ages by d; reset if last exceeds W; if first exceeds W, shift once or twice; otherwise apply original quarter/half equality-and-age rules, replacing relevant ages with zero. After the update every ordered age lies in 0..W. This finite transition system is exact for the stated supplied domain.

Breadth-first search from ages (0,0,0) with elapsed time capped at W+1 reaches a fixed point; capping elapsed only distinguishes warm states (t>W) and does not change transitions. The exact retained first age is at least one in every reachable warm state for the three tested windows. The exact true-window oldest sample age is at most W, so time lag is at most W−1. To prove the bound tight, mark a sample at an arbitrary reachable warm state and search exactly W subsequent supplied time units for a final state with first age one; the marked sample ensures the true oldest is exactly at t−W. The finite reconstructed witness proves time lag W−1. Linear monotone supplied values in time give the same exact numeric value gap. These are complete finite-state bounds for W=8,16,32 and the admitted jitter domain, not a theorem for all window sizes or arbitrary streams.

| W | Reachable states (incl. capped elapsed) | Warm age states | Tight uniform step-1 lag | Tight step-{1,2} time lag | Witness updates |
|---:|---:|---:|---:|---:|---:|
| 8 | 117 | 97 | 3 | 7 | 25 |
| 16 | 765 | 723 | 7 | 15 | 79 |
| 32 | 5,693 | 5,607 | 15 | 31 | 283 |

All 25,776 reachable unique age-triple outgoing transitions in both directions checked against exact original C O0/O2/UBSan and both actual native cold builds (timestamps near raw modular wrap). 774 additional serial witness state-feedback updates with independent C and native states, full witness histories retained in receipt; 26,550 comparisons. The prior source/object identities unchanged, original full C/header checked. These are independent mathematical test vectors; no corresponding original upstream KUnit test was identified. No actual kernel replacement, live clock/scheduler or production deployment.
