# Anonymous fixed-point recurrence — constant fraction alternative

Only the historical supplied u64/u32 numerical function. No actual
system load, scheduler, clock or state. The existing scalar caller
always supplied fraction=11 to the private fixed-power computation.
Hence initial 2048 and half 1024 are exact constants. Its two private
rounded-product calls are inlined as the same uint64 wrapping
multiply/add and right shift by 11. The zero-count branch, bit test,
remaining-exponent test, and conditional squaring order are all
unchanged. The exact real typed native_linux_sched_calc_load_scalar_lp64_v1
provider remains byte-identical and the original caller ABI is unchanged.

Both independent cold old and new complete two-object typed graphs
link forward/reverse and pass the unchanged strict decoder before
any actual invocation. Old raw2912/engineering12856, new
raw2512/engineering11656; provider raw976/engineering7048 unchanged.
All 6,087 historical rows reproduce the original transcript hash,
12,174 new native and 6,087 old native calls, 18,261 true original
LP64 C O0/O2/UBSan rows. Missing provider and typed width mismatch
are refused. Four actual compiled mutants, each strict-qualified
before invocation, are detected (including same-name wrong provider).
The four actual old/new 16KiB guarded host images with 4KiB caller
reserve pass 55 calls and two guard faults each.

Complete fixed 6,087-row LP64 same-caller actual cost, 16 fresh
ABBA/BAAB processes, 486,960 checked calls including first passes.
Old/new paired hot medians 649.31/468.55 ns/call: 1.39x faster,
about 27.8% lower. Original C/new 88.38/476.90 ns/call: new remains
5.40x slower than C. Fresh first pass is after load/corpus preparation,
not physical cache flush. No performance or adoption claim beyond
the isolated numerical comparison.

No actual scheduler or production path. Existing historical original
and provider evidence remains unchanged. Reproduce the strict-first
test before running its cost script:
```
python3 tests/test_linux_sched_calc_load_n_scalar_const_frac_v2.py \
  --compiler <pinned-compiler> --original <pinned-source> --build <empty-dir>
python3 tests/benchmark_linux_sched_calc_load_n_scalar_const_frac_v2.py \
  --build <same-build-dir>
```
