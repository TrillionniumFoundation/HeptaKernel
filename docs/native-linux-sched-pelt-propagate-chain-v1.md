# Copied PELT utilization/runnable propagation and linked typed sum update

Ports the arithmetic of original Linux `update_tg_cfs_util` and
`update_tg_cfs_runnable` to ordinary native HIA value projection. The
actual resulting copied average/sum deltas conditionally feed the previously
qualified native typed `__update_sa` arithmetic in the same ordinary ELF.
The original C oracle invokes exact complete original functions on local
copied structures. Its typed macro body is unchanged; a local wrapper records
the two scalar deltas. No actual task, cgroup, kernel memory, atomic operation,
or live scheduler state is accessed.

Projection input 40 LE bytes: mode 0 runnable u64 sum or 1 utility u32
sum, copied child avg, entity avg and sum, period contribution 0..1023.
Output 40 LE bytes: changed bit, new entity avg/sum, average-delta and
sum-delta signed bit patterns. A zero avg-delta leaves entity values unchanged.
When the original signed-long sum difference is not representable, the native
adapter rejects before writing. For utility mode the multiplication and old
sum have u32 width. The copied parent sum width is guarded independently.

Replay:
```sh
python3 tests/test_linux_sched_pelt_propagate_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-propagate --fair-original /path/fair --pelt-original /path/pelt
```
The fair folder additionally supplies exact pinned compiler_types.h.
8,121 original C O0/O2/UBSan/HIA/model accepted copied cases, 7,941 changed;
1,800 projection and one parent-width refusal; 70 shape refusals, two compiled
linked mutations, three missing/wrong provider controls, exact cold ELF
bytes. No production adoption.
