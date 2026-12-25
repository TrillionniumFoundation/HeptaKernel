# Anonymous ordinal arithmetic: matched fixed-divisor cost

Both independent CPU8-affined ABBA/BAAB rounds contain 2,669,280 timed checked calls and 256,640 separate prechecks. The common direct scalar caller uses all 21,410 original anonymous day/mode values in their original within-field order. Original C cost and C correctness calls use only the 17,100 original defined field rows (four groups of 4,275); the 4,275 validity-only and 35 refusal rows are explicitly native-only. No actual clock or system state is queried. Both original and candidate exact two-object ordinary graphs pass all seven unchanged 16 KiB strict entries before any timing; the separately pinned original O2 UBSan semantic/guard report is unchanged.

Hot median factor old HIA / new HIA across modes A / B:
* Year 1.184x / 1.121x.
* Month 1.099x / 0.959x (mixed).
* Day 1.106x / 1.179x.
* Day-of-year 1.075x / 1.294x.
* Unchanged validity-only 1.169x / 1.032x (measurement variation).
* Unchanged refusal 0.984x / 0.984x.

Original O2 C remains faster for each measured field in both rounds, approximately 1.06–5.95x, including substantial year-mode variation across the two observations. First-pass mode results are partly mixed. Full raw timings and original checksums are retained. The original distinct full route graph remains HOLD and was not executed, and this candidate is not a production or default replacement.
