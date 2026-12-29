# Matched original LP64 macro versus V4: performance blocker remains

The exact previously qualified V4 ordinary anonymous copied numeric source,
native object and 7,770-row historical transcript are unchanged. Replay
reconstructs the *entire* original qualified LP64 valid corpus, including the
5,204 original public macro-test rows and all prior additional arrays.
The original Linux source and KUnit excerpt locks are checked. No unsafe
original signed-domain rows are timed; no ILP32 timing is extrapolated.

Two C arms are measured: the exact original macros directly over valid
aligned numeric arrays, and the previous exact original copying oracle
(which copies signed/unsigned local arrays before its macro). Both use the
same function-pointer ABI and identical checked C corpus sweep as the
frozen HIA V4 LP64 candidate. Each arm checks the returned index for every
call, and all inputs are supplied ordinary data. Unlike the C macro's
valid-input contract, HIA also validates its full input; the direct macro
may terminate early. This difference is deliberately *not* removed from
either implementation, so the measurement does not isolate language
overhead or claim the same validation work.

Four ABBA/BAAB subprocess blocks, two per C arm, compare four fresh HIA
images and four fresh C images per pair. Cold means the first sweep of the
newly started process after dlopen and corpus preparation, not flushed
instruction/data/OS caches. Hot means the median of five timed 8-sweep
samples after first sweep and two warmup sweeps. No physical cache
eviction or CPU performance isolation is claimed. All 5,345,760 calls
return the correct values, including timed and warmup calls.

| Baseline | C first sweep ns/call | HIA first sweep ns/call | C hot ns/call | HIA hot ns/call |
| --- | ---: | ---: | ---: | ---: |
| Direct original macro | 35.97 | 1932.93 | 21.12 | 2391.10 |
| Previous copying oracle | 54.63 | 2023.87 | 48.30 | 1823.95 |

HIA was slower in both conditions and both comparisons. The warm C/HIA
median ratios were 0.00883 and 0.02648; these are isolated measurements
on an unpinned shared host, not a production kernel performance result.
Variation between blocks is retained in the receipt. No candidate is
changed or promoted, no original validation bound is relaxed and no
actual scheduler/system-state interaction occurs. The performance gate
remains open.

Replay:

```
python3 tests/benchmark_linux_sched_supplied_closest_index_original_lp64_v1.py \
 --compiler <pinned-compiler> \
 --original <pinned-original-source-bundle> --build <empty-directory>
```
