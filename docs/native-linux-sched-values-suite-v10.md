# Ordinary native Linux scheduler values replay suite V10

Adds copied EEVDF reweight, PELT decayed predicates, attach/detach and
attach-then-detach roundtrip numeric tranches to immutable V9. V10 cold
replays all 61 tranches and requires prior V9 report byte-for-byte. Full
mode requires exact regenerated original-source receipt bytes; fixture-only
mode allows only explicit false full-source provenance.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v10.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v10-fixture
```
Full-original replay:
```sh
python3 tools/replay_native_linux_sched_values_v10.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v10-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```
All ten source folders follow V9 including exact pinned compiler_types.h.
Supply all or none; use fresh build outside source tree.

Disposable fail-closed controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v10.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v10-negative
```

Dot verified all 426 changed remote path Git blobs at preceding actual
head 2b9be687b98951912e9d3e09a7f54a24d48354f9 against local bytes.
61/61 full-original and 61/61 fixture-only independently cold replayed;
five V10 negative controls rejected. Aggregate count sum 1,038,592 includes
overlapping cases and some invalid-domain/shape counters, not unique original
C cases or kernel coverage. Only copied numerical evidence; no actual
scheduler, task, tree, group, memory atomics, hardware or production operation.
