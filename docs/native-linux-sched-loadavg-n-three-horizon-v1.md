# Ordinary direct two-level typed multi-step horizon values
 
Only the original three `calc_load_n` assignment statements from Linux
`calc_global_nohz` are projected, at pin
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This does **not** implement
NO_HZ logic, timers, actual clocks, missed tick calculation, actual global
loads, atomic operations or runtime publication. All values are supplied.
 
Input five LE u64 words: three initial averages, already supplied active
value, and count fitting the original called u32 count parameter. Output
three copied u64 average values. Shape/count errors return encoded -22 with
unchanged output. Caller has three real R_X86_64_PLT32 typed references to
`calc_load_n`, itself containing one true typed reference to `calc_load`.
Both pinned ordinary native dependency objects are actually linked. There
is no host arithmetic implementing these calls.
 
4,360 valid copied inputs compare exact source-locked original statements
and original calc_load_n code (C O0/O2/O1+UBSan), independent Python model,
and two cold linked HIA images. 35 shape/3 count refusals. Missing either
dependency rejects link, wrong imported width rejects compile, mutated
same-name provider rejects identity; two compiled semantic mutants detected.
Cold objects and shared images are byte-identical, fixture-only receipt
agrees except provenance. No original kernel function replaced.
 
```
python3 tests/test_linux_sched_loadavg_n_three_horizon_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/loadavg
```
