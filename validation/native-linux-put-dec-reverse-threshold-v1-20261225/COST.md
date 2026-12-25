# Match-affinity host cost

Two fresh runs on CPU 8, each 5,073,408 timed calls with complete 16-byte output, returned offset and poison validation. The same 4,404 original x64 mode 0/1 rows are timed using old HIA, threshold HIA and the exact original C bodies compiled at O2 through a common caller; O0 and UBSan original C also checked. Mode 2 is intentionally not timed in this x64 C comparison; its true i386 original semantic tests remain unchanged.

Mode 0 threshold/old elapsed paired medians 0.670 and 0.675; all twelve pairs improve. Mode 1 medians 1.012 and 0.959 are mixed (the algorithm is unchanged in that mode). Threshold/C ratios remain approximately 14.97/17.69 for mode 0 and 24.48/23.77 for mode 1. This is an improvement only relative to the old HIA in the counted mode, not C-performance parity, actual kernel execution, or production selection. The original strict gate and full value scope remain unchanged.
