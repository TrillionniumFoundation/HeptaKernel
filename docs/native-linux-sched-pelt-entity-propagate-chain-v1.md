# Copied PELT entity propagation complete numeric chain

Ordinary HIA copied gate arithmetic for original
`add_tg_cfs_propagate` and `propagate_entity_load_avg` plus real linked
native util/runnable, weighted load, and typed SA providers. The native gate
uses only supplied task/child/parent flags and signed contribution bit
patterns; no real task lookup or group read. It refuses original signed
addition overflow before writing. Gate result controls all later arithmetic.
The actual updated copied utilization sum feeds weighted-load computation,
in the original order.

The exact complete original Linux propagation function and all numeric
helpers are C-compiled together on local copied structures. The original
pointer helpers return only fixture structs and trace adapters are no-action.
The test compares every copied final field, flags and contribution against
independent Python and original C O0/O2/UBSan. Original signed domain, u32
utility width, copied load-sum invariant, and narrowed group divisor guards
remain. No actual scheduler, task, cgroup, kernel memory or atomic operation.

Gate ABI 40 LE bytes: explicit task flag, child propagate flag, parent
propagate flag, parent signed sum and child signed sum. Result 32 LE bytes:
called, child flag, parent flag, parent signed sum. Invalid flags or signed
addition overflow rejects without writes.

Replay:
```sh
python3 tests/test_linux_sched_pelt_entity_propagate_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-entity --fair-original /path/fair --pelt-original /path/pelt
```
Fair folder additionally contains exact pinned compiler_types.h.
5,639 accepted copied chains; 2,603 propagated, 870 gate/1,087 runnable/
601 load/one width refusal, 70 shape refusals, four compiled linked mutants,
five missing/wrong providers, byte-identical cold shared ELF. No production
adoption.
