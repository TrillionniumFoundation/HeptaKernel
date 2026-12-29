# Double independent remote-cold replay — ordinary numerical selector

Materialized by two separate GitHub plugin read passes from immutable
HeptaKernel c7eed2dc11eb2f49274843ee164552ad62883447 and pinned
gregkh/linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
26 candidate/test/reference-lock/excerpt files and three full original
Linux source files matched each run (58 independently read files).
The original test and original resource/strict checks were unchanged.
Only the small fetched text roots briefly occupied the normal source
filesystem; full original source and both independent builds were
temporary. The 52 verified redundant text copies were reclaimed;
original evidence and all other workspaces were untouched.

The exact original test ran twice without importing local test sources.
Both complete runs pass, each 30,395 original rows, 60,790 new and
30,395 prior strict native comparisons, and 91,185 actual original
C profile comparisons. Total 182,370 native comparisons and 182,370
C comparisons; ten actual strict-first compiled semantic mutants.
Eight actual 16KiB/4KiB host guards, 448 checked calls and 16 stack
guard faults. Both new strict raw peak3728/engineering15304 and
old3744/15352 unchanged. All historical common semantic/result,
source/object/link, mutant, and guard fields (22) match exactly.
The only differing receipt field is original_C_profiles, due to
the UBSan binary's embedded build-specific absolute C source filename;
the two original C source bytes and O0/O2 objects match, ABI and
actual UBSan value checks pass. The actual UBSan object hashes are
retained, not incorrectly called byte-identical.

Both prior strict-qualified scalar images are within the original
gate. No HOLD graph was invoked. No new timing claim; historical
cost remains historical. No actual scheduler, clock, load or system state.
