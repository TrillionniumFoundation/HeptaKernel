# Copied PELT weighted load propagation and typed parent update chain

Original Linux `update_tg_cfs_load` and `se_weight` arithmetic on
explicit copied fields. Native HIA projects the resulting child contribution
clear, changed bit, entity sum/avg and two signed delta bit patterns.
Actual linked native scale and typed parent sum-floor providers cross-check
the weighted delta and compute the copied parent update. The original C
oracle runs the complete pinned function on local copies, recording only
its scalar update arguments, with no real kernel memory, cgroup, task,
atomic, hardware, or scheduler operation.

Input projection 64 LE bytes: supplied signed propagate runnable bit
pattern, entity load sum and average, utility u32 sum, raw entity load
weight, group load sum, raw group weight, period contribution 0..1023.
Require entity load sum <= divider (copied invariant), utility width u32,
and original signed weighted product representable. Original positive
addition, negative estimate, running floor, zero contribution and zero
average-delta behavior retained. The original `div_u64` takes a u32 divisor:
a full nonzero scaled group weight is narrowed before division, as direct
original C comparison demonstrated. A divisor narrowing to zero is refused
rather than invoking undefined C division. Output 48 LE bytes: new copied
propagate field, changed, new entity sum/avg, average-delta and sum-delta.

Replay:
```sh
python3 tests/test_linux_sched_pelt_load_propagate_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-load-propagate --fair-original /path/fair --pelt-original /path/pelt
```
Fair folder additionally includes exact pinned compiler_types.h.
6,975 accepted original C O0/O2/UBSan vs native and independent model,
4,942 changed, 2,478 negative contribution, 1,224 domain and 70 shape
refusals, four compiled linked mutations (including divisor width), four
missing/wrong provider controls; exact cold ELF match. No runtime integration.
