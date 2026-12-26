# Native Linux LP64 fair copied scalar chain V1

The independently verified ordinary x86-64 native HIA modules for nice mapping, LP64 scale, fair delta, modular vruntime comparison, bounded eligibility and bounded average scalar values are linked together in one shared object. Each input source and reconstructed object is verified directly against its prior native receipt. Both complete cold link products match byte-for-byte. This is a real linked host test of the prior primitive implementations; no new replacement of the complete Linux update_curr function or actual fair scheduler is claimed.

An explicit copied input contains nice (signed bit pattern), delta_exec, copied current vruntime, probe vruntime, signed sum_w_vruntime bit pattern, base sum_weight, zero_vruntime, sum_shift. The host harness calls actual native exports in causal order:
1. nice mapping -> raw weight -> LP64 scale;
2. fair delta using scaled weight -> copied current vruntime + delta (the original exact arithmetic statement extracted from fair.c);
3. current-adjusted eligibility snapshot before rebase;
4. bounded avg_vruntime projection -> copied sum and zero rebase;
5. current-adjusted eligibility after rebase and original modular vruntime relation to resulting virtual average.

The exact original upstream C helpers plus that one original arithmetic statement are independently combined in a copied-field reference. Full original fair/nice/math source identities are verified by existing locks. No original scheduler action, time sampling, trace, queue or pointer identity is called. Original domain guards are preserved: no C is invoked for invalid nice, out-of-bounds effective load or original negative bias signed UB. The harness reports the first rejected stage and compares against the independent mathematical model. Downstream stages are not called after refusal. The same accepted 30-field results match original GCC O0/O2 and O1 UBSan with no recovery, and independent Python models. Actual native call counters, reconstructed hashes, valid/refused stage counts, and transcript digest are retained. Four different compiled linked object mutations are detected within the actual composite sequence.

Replay:
```sh
python3 tests/test_linux_sched_fair_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-fair-chain-replay
```
Optional --nice-original --fair-original --pelt-original together verify exact full original source blobs and excerpts. No live scheduling, policy selection, performance gain, hardware, locking or production integration validated.
