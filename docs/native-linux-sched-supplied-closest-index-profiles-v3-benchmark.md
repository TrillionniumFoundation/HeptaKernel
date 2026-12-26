# Paired ordinary native closest-index benchmark (V2/V3)

Compare the two exact previously qualified native objects on the
same ordinary user-mode C caller, same copied arrays and queries,
same width profile and repetitions. The benchmark measures process
elapsed time outside the candidate. No live kernel/driver route is
used. Checksums verify every run's returned numeric index. Seven
alternating order paired rounds per profile, two independent runs;
72 profiles each (two widths, three lengths, four modes, three query
positions). Each run contains 904,320 actual native calls including
warm checks. Both complete raw timing arrays are preserved.

Speed ratio is V2 elapsed / V3 elapsed, so >1 favors V3.

| Query position | Profiles | Run 1 median | Run 2 median |
|---|---:|---:|---:|
| Early | 24 | 0.792 | 0.784 |
| Middle | 24 | 1.022 | 1.026 |
| Late | 24 | 1.227 | 1.227 |
| All | 72 | 1.022 | 1.026 |

The source-derived reduction in value loads is not a universal speed
win: V3 is slower in all 24 early-choice profiles in both runs. It
wins all 24 late-choice profiles; middle is mixed. A minimum ratio
0.299 in the first run does not reproduce in the second (minimum
0.646), so it should not be treated as a stable worst-case estimate.
The overall 39/72 and 44/72 faster profiles cannot establish a
production distribution or end-to-end speed improvement. V2 remains
retained, and no default promotion is justified on this evidence.

Run with `python3 -B tests/benchmark_linux_sched_supplied_closest_index_profiles_v3_native.py
--compiler PINNED_COMPILER --build NEW_BUILD`.
