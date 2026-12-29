# Ordinary native Linux scheduler values replay suite V7

Adds four independently qualified copied PELT typed sum, util/runnable
propagation, weighted load propagation and complete copied entity propagation
tranches to immutable V6. V7 cold-replays 49 tranches and requires the prior
V6 aggregate report byte-for-byte unchanged. Full-source mode requires exact
regenerated receipt bytes; fixture mode allows only explicit false source
provenance.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v7.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v7-fixture
```
Full-original replay:
```sh
python3 tools/replay_native_linux_sched_values_v7.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v7-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```
The ten source directories follow V6, plus exact pinned original
`include/linux/compiler_types.h` in the fair folder named compiler_types.h,
bound by the new typed arithmetic source lock. Supply all or none, with
fresh build location outside the source tree.

Disposable fail-closed controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v7.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v7-negative
```

Dot verified all 342 changed path Git blobs at prior remote head
c2a99b7d57084e57d6a2472102aff88b32df9bc7 against local bytes.
49/49 full and independent 49/49 fixture-only cold runs passed; five V7
negative controls rejected. Aggregate count sum 957,531 includes overlapping
comparisons and some invalid-domain/shape counters, not unique C cases or
kernel-wide coverage. Copied arithmetic only; no actual scheduler, memory
atomic, group, task or hardware operations, and no production adoption.
