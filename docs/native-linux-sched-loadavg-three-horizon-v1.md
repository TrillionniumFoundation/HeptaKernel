# Ordinary direct typed three-horizon copied load average update
 
This candidate projects **only three original scalar assignment statements**
from pinned Linux `calc_global_load` (1/5/15-minute fixed-point values).
They are exact source-locked snippets; no original timer, global load count,
atomic, runqueue, wall clock or publication operation is implemented.
 
The HIA module accepts four LE u64 supplied values (three prior averages and
an already supplied active value), returns three copied updated averages.
Each calls `native_linux_sched_calc_load_scalar_lp64_v1` via an actual
typed HIA import using original EXP_1/EXP_5/EXP_15. Caller ET_REL has three
real R_X86_64_PLT32 relocations to the provider. Exact provider source and
object identity checked before linking. Wrong typed imported width rejects
compile, missing provider rejects link, and same-name changed provider
rejects identity and gives detected wrong semantics in disposable test.
 
4,492 three-way comparisons against the actual original statements in an
isolated C oracle (O0/O2/O1+UBSan), independent Python integer model and
two cold linked HIA images. The test also feeds the resulting three
averages into the separate native display provider in the same shared image
via the host (not a direct HIA import for display). 35 shape refusals
preserve guards; two actual compiled semantic mutants detected. Cold
caller/provider/display objects and shared images identical, fixture-only
matches original-source receipt except provenance. No real scheduler calls,
default adoption or actual kernel replacement.
 
```
python3 tests/test_linux_sched_loadavg_three_horizon_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/loadavg
```
