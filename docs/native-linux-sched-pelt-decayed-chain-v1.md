# Copied PELT time, sums, averages and diagnostic decay predicates

Ordinary native HIA copied arithmetic for original Linux
`load_avg_is_decayed`, `cfs_rq_is_decayed`, and `skip_blocked_update`,
with the actual qualified native copied-clock and average providers feeding
the predicate inputs. The original C PELT sum/avg functions and exact
predicate bodies run on local copied structures. Child presence is explicitly
supplied (no actual list lookup); warnings are local numeric predicates,
not real diagnostics. No actual clock, task, queue, kernel memory, hardware,
atomic or scheduler operations.

Predicate ABI 80 LE bytes: load/runnable/util sums, three averages,
copied weight, child-presence flag, contribution, propagate flag.
u32 util sum and 0/1 flags guarded. Output 40 LE bytes: aggregate decayed,
warning predicate, copied queue decayed, queue warning predicate, blocked
skip. In the linked chain actual old averages remain untouched when original
clock does not request average recomputation.

Replay:
```sh
python3 tests/test_linux_sched_pelt_decayed_chain_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-decayed --fair-original /path/fair --pelt-original /path/pelt
```

8,193 accepted original C O0/O2/UBSan/HIA/model, 911 decayed,
63 warning predicates, 976 skip; four domain and 70 shape refusals,
three compiled linked mutations, four missing/wrong providers,
identical cold ELF. No live predicate, scheduling or production adoption.
