# Ordinary scalar fold vs proof-equivalent linked remainder

Same exact native fold, remainder caller and external divisor-provider
objects. Identical compiled ordinary C function-pointer harness, seven
alternating paired rounds on the same caller-supplied values. Two
independent runs, 45 profiles each and 20,644,560 actual scalar calls
per run including warm checks; all checksum results exact.
No codec, system or kernel route is timed. Every raw paired observation
is retained.

Median ratios (fold time / linked remainder time, >1 favors remainder):

| Input group | Run 1 | Run 2 |
|---|---:|---:|
| Negative identity | 1.005 | 0.997 |
| Already reduced | 1.110 | 1.098 |
| Exactly first-fold boundary | 0.949 | 1.150 |
| Wide positive | 1.618 | 1.725 |
| Mid positive | 1.535 | 1.398 |
| Overall | 1.111 | 1.150 |

32/45 and 34/45 profiles favor the alternate. Large values for small
mm can avoid many original folding iterations, but one-fold and
negative cases are mixed. Maximum ratios 7.67 and 8.94 are specific
microbenchmark observations, not general or system-level improvement.
The unchanged fold source remains available. No production/default
promotion follows from this measurement.

```
python3 -B tests/benchmark_linux_sched_supplied_modnn_remainder_link_v2_native.py \
    --compiler PINNED_COMPILER --provider-root PINNED_PROVIDER_DIR \
    --build NEW_BUILD
```
