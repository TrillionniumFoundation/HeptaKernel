# Ordinary native Linux scheduler values replay suite V9

Adds copied average-placement-rebase, non-paranoid weighted sum, linked
placement-sum-eligibility and bounded checked weighted-sum retry numeric
tranches to the immutable V8 suite. V9 cold-replays all 57 tranches, with
the prior V8 aggregate report required byte-for-byte. Full-original mode
requires exact receipt bytes; fixture-only mode allows only explicit
false full-source provenance.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v9.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v9-fixture
```
Full-original replay:
```sh
python3 tools/replay_native_linux_sched_values_v9.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v9-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```
All ten original folders follow V8 (including exact pinned compiler_types.h
in fair). Supply all or none. Fresh build outside source tree only.

Disposable fail-closed controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v9.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v9-negative
```
Dot verified all 399 changed-path Git blobs at actual previous remote head
b9a15f6bc1c570ac34515ddbfd77fe83cb4b5bc2 against local bytes. 57/57 full-source
and independent 57/57 fixture-only cold runs passed; all five V9 controls
rejected. Aggregate count 1,015,664 includes overlapping cases and some
invalid-domain/shape counters, not unique C cases or whole kernel coverage.
Only copied numeric projections; no real enqueue, queue/tree traversal,
scheduler, kernel memory, hardware, privilege, panic or production operations.
