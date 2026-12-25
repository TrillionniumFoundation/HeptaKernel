# Exact existing copied signed32 numeric array candidates: cost and stack

This adds evidence only, no new HIA source. Fixed #438
b42e286a644289af2c50481bd2480c10586fb359 supplies original value source,
original oracle/header/KUnit lock and prior strict alternate. The original
source/object cold identity is unchanged, the prior alternate exact source
and object is unchanged. Both use the unmodified root strict decoder.

The old six-frame worst path is wrapper → exported operation → sift
→ less → get_value → read32. The latter three frame allocations are
816 + 688 + 976 bytes before fixed overhead; sift_down contributes
1584. The original five formulas are 19816,19624,17800,19768,19960
(heapify,pop,push,pop_push,del), all strictly HOLD. Existing alternate
uses bytewise most-significant-first signed comparison and direct
four-byte read/write rather than the nested fetch chain. Its already
qualified formulas 16168,15976,14152,16120,16312 all PASS, verified
again unchanged. This is not a new alternate or weaker formula.

Additional guarded host checks run only anonymous caller-owned integer
arrays, cap64 and cap8192, both min/max modes. Exact original C numeric
oracle prepares expected entire output arrays before the actual guarded
host call. Each original cold image, and each old/alternate benchmark
image, passes 20 valid calls plus 5 invalid no-write calls on an actual
16KiB stack with 4KiB live caller reserve and two actual child guard
faults. Passing actual guards does not turn old conservative HOLD into PASS.
No actual scheduler, production, kernel or device operations.

The benchmark reconstructs all 6400 prior fixed state-feedback occurrences
from exact original C and matches their original transcript SHA256.
One identical C function-pointer sweep resets each row's copied input,
checks returned count/status, whole resulting array and guard sentinels
for original C, old native, and existing alternate native. Original C
adapter checks the same shape/count/mode/value inputs; raw native
per-access checks need not be identical instructions. There are sixteen
fresh processes ABBA/BAAB and 4,403,200 checked timing/warmup calls.
First sweep is in a fresh process after load/corpus preparation, not a
physically cold cache. Hot is median of five eight-sweep samples after
first and two warmup sweeps; shared host not performance isolated.

| Pair | Baseline first ns/call | Existing alt first | Baseline hot | Existing alt hot |
| --- | ---: | ---: | ---: | ---: |
| Original C | 66.89 | 326.11 | 55.45 | 310.44 |
| Old HIA | 814.95 | 326.49 | 812.90 | 301.63 |

Existing alternate is about 2.69x faster than old HIA but about 5.60x
slower than original C on this copied-array corpus. Scoped strict stack
and value gate remain passed for the existing alternate; C performance
gate remains open. No implementation changes or production adoption.

Replay from the exact reference root containing the frozen decoder and
original files, using PIN-locked compiler. The benchmark additionally
takes the exact existing alternate root (same commit is suitable).
```
python3 tests/test_linux_min_heap_s32_values_stack_v1.py \
 --compiler <pinned-compiler> --reference-root <frozen-root> --report <json>
python3 tests/benchmark_linux_min_heap_s32_existing_alt_v1.py \
 --compiler <pinned-compiler> --reference-root <frozen-root> \
 --alternate-root <frozen-root> --report <json>
```
