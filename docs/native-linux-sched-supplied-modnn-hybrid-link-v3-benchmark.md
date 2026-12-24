# Three-way ordinary numerical fold / remainder / hybrid measurement

Two independent counterbalanced runs, all six order permutations per
profile, 45 scalar profiles and 26,543,160 actual checked calls per
run. The same ordinary compiled C caller, exact native objects and
caller-supplied inputs are used throughout. No actual codec or
kernel timing is measured. All raw observations are preserved.

Median ratios >1 favor the hybrid V3:

| Input group | V1/V3 run 1 | V1/V3 run 2 | V2/V3 run 1 | V2/V3 run 2 |
|---|---:|---:|---:|---:|
| Negative | 0.990 | 0.973 | 1.032 | 1.053 |
| Already reduced | 1.147 | 1.192 | 1.101 | 0.997 |
| One fold | 1.083 | 1.039 | 0.908 | 1.055 |
| Wide | 1.207 | 1.485 | 1.027 | 0.797 |
| Mid | 1.263 | 1.777 | 0.998 | 0.927 |
| Overall | 1.107 | 1.138 | 1.009 | 0.997 |

The hybrid reduces the mathematically derived remainder-branch
partition in the functional corpus but does not show a stable direct
V2 performance improvement on this measurement grid. It wins 24/45
and 22/45 comparisons against V2. One-fold and wide cases vary
between runs. All three functionally correct alternatives remain
retained; no new preferred universal performance route or production
promotion is justified. The large isolated maximum ratios are
not treated as stable end-to-end improvement.

```
python3 -B tests/benchmark_linux_sched_supplied_modnn_hybrid_link_v3_native.py \
 --compiler PINNED_COMPILER --provider-root PINNED_PROVIDER_DIR \
 --build NEW_BUILD
```
