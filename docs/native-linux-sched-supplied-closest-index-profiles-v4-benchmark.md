# Counterbalanced three-way ordinary closest-array microbenchmark

Same exact original-qualified native V2/V3/V4 objects, same copied
array cases and compiled C caller. Two separate three-way runs,
six order permutations per profile, 72 profiles and 1,162,944 actual
native calls per run including warm checks. Each returned index
checksum is checked. Timings are ordinary isolated process elapsed
time, not kernel scheduling, live device timing or service/production
measurements. Full raw observations are retained.

Median ratio >1 favors V4 in the following V2/V4 and V3/V4 ratios:

| Position | V2/V4 run 1 | V2/V4 run 2 | V3/V4 run 1 | V3/V4 run 2 |
|---|---:|---:|---:|---:|
| Early | 1.031 | 1.060 | 1.272 | 1.249 |
| Middle | 1.269 | 1.295 | 1.235 | 1.218 |
| Late | 1.474 | 1.471 | 1.170 | 1.211 |
| All | 1.269 | 1.295 | 1.229 | 1.219 |

V4 is faster than V2 in 67/72 and 66/72 profiles, faster than V3
in 71/72 and 72/72. The previous v3 early-query regression repeats
in this matched three-way run (V2 beats V3 in all early cases);
specialized tail validation largely removes it, but five and six
early V4 profiles remain slower than V2 respectively. Hence V4 is
the preferred ordinary numerical trial candidate for this measured
grid, not a universally dominant route or a production/default
promotion. The original V2 and V3 evidence remains intact, including
negative timing observations. Real application distribution and
actual kernel integration are not measured.

```
python3 -B tests/benchmark_linux_sched_supplied_closest_index_profiles_v4_native.py \
    --compiler PINNED_COMPILER --build NEW_BUILD
```
