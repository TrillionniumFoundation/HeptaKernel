# Fixed highest-bit stages: actual matched original anonymous numeric cost

Two independent CPU8-affined ABBA/BAAB observations each execute 3,212,040 timed checked calls and 82,360 additional prechecks, on the exact 10,295 original numeric scalar input rows (2,059 per original export). The common direct caller uses the original locked O0/O2 C oracle and exact original/new HIA source/object/ABI identities. Complete old/new five-entry static gate passes precede all actual timings. The independent original 16 KiB protected-thread result is pinned. CPU affinity is not an exclusive reservation.

Paired hot median speed factors old HIA / new HIA (A / B):
* FLS32: 2.658x / 2.926x.
* FLS64: 2.982x / 3.346x.
* FLS64 nonzero: 3.097x / 2.525x.
* Unchanged FFS32 control: 1.092x / 1.113x; unchanged FFS64 nonzero control: 0.846x / 0.891x.

All three changed highest-bit modes improve in both rounds and first-pass medians. The changed modes are still approximately 3.5–5.4 times slower than original O2 C; the unrelated FFS controls also show measurement variation even with fixed CPU affinity. Full raw measurements and original correctness evidence are retained. This is not an actual kernel/system benchmark, no default-provider adoption or whole-target closure is inferred.
