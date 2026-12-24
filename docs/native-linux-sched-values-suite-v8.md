# Ordinary native Linux scheduler values replay suite V8

Adds four verified copied entity rescale, PELT reweight, proportional weight
and entity placement value tranches to immutable V7. V8 cold-replays 53
tranches, requiring the prior V7 aggregate report byte-for-byte identical.
Full-original mode requires all receipt bytes; fixture-only mode allows
only explicit false full-source provenance.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v8.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v8-fixture
```
Full-original replay:
```sh
python3 tools/replay_native_linux_sched_values_v8.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v8-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```
All ten source directories follow V7, including exact compiler_types.h in
fair, or no original folders. Fresh build outside source tree only.

Disposable negative controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v8.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v8-negative
```

Dot verified all 373 changed remote path Git blobs at prior head
020d167d426376c73a5f1bf570dde2417db5e627 against local bytes. 53/53 full
and independent 53/53 fixture-only cold replays passed; five V8 negative
controls rejected. Aggregate count sum 989,318 includes overlapping cases
and some invalid-domain/shape counters, not unique C observations or
kernel-wide coverage. Copied value arithmetic only, no real task, queue,
scheduler, memory atomics, hardware or production operations.
