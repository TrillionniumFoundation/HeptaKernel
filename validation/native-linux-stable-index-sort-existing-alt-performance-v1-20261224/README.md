# Existing stable anonymous array alternate: actual matched cost

No new HIA candidate source is introduced. Fixed #438
58bd61a43d5d1557ddec5812990ee96941015ecf ten original, alternate,
provider, test and prior evidence blobs are checked. Old candidate uses
exact old typed graph (ordinary array merge), existing alternate uses
exact standalone stable signed32 LSD radix numeric array. Prior old
strict/guard failures (six actual SIGSEGV) remain retained. Prior
alternate scoped strict 16312 and five actual guard calls remain PASS;
neither guarded-state nor original correctness is relabeled as a new
result. Timing runs are on normal ordinary host stacks, not the failed
old 16KiB guard environment.

The previous exact original list_sort C body is built using the existing
local synthetic C reference wrapper. That wrapper prepares and sorts
private synthetic local test nodes, verifies signed-key ordering and
ties, and copies the tuple values to an output array. There is no actual
kernel list input or address/state access. The timed C adapter invokes
the same original reference in documented comparator mode 0, with the
same external shape preflight, untouched tail/scratch on trivial
count, and scratch result plus data copyback. C synthetic adapter cost
is included; it is not an original kernel array implementation. The
C modes and three profiles were already evaluated in the original
report, not claimed as new target-kernel runs.

All 680 fixed prior corpus rows, 189718 numeric records per sweep, match
the exact historical stable signed-key/payload result digest. The same
compiled C function-pointer caller resets input and scratch to fixed
values and checks full stable output, scratch, extent/tail/sentinels
for every actual call. Each arm additionally refuses all six original
malformed inputs before any write and permits both zero-byte trivial
views. Sixteen fresh processes ABBA/BAAB (five full sweeps each) yield
54,400 checked calls. Cold is first sweep after dlopen and corpus
preparation, not hardware cache flushing. Hot is median of three full
sweeps after first and warmup pass.

| Pair | Baseline first ns/call | Existing alt first | Baseline hot | Existing alt hot |
| --- | ---: | ---: | ---: | ---: |
| Original C local-reference adapter | 12929.94 | 2196652.39 | 12082.31 | 2152814.13 |
| Old HIA normal host stack | 1472200.54 | 2393624.70 | 1376622.58 | 2215588.39 |

Existing alternate is slower than both old HIA and local C reference on
this fixed corpus (hot old/alt ratio 0.621; C/alt ratio 0.00561).
The alternate's prior scoped stack PASS does not imply speed. The
old's lower normal-stack timing does not waive its actual guarded
failures. No source, predicate, tie-order, extent or stack threshold
change, no adoption and no actual system/production claim.

Replay using pinned compiler and fixed #438 reference root:
```
python3 tests/benchmark_linux_stable_index_sort_existing_alt_v1.py \
 --compiler <pinned-compiler> --reference-root <fixed-root> --report <json>
```
