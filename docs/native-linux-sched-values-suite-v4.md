# Ordinary native Linux scheduler values replay suite V4

Adds four independently verified copied tree summary, linked slice/lag/protect,
group-share ratio and linked group mode value tranches to immutable V3.
V4 requires the previously committed V3 full/fixture aggregate report bytes
to match; V3 preserves V2 and V1. Full provenance regenerates exact receipt
bytes; fixture-only mode explicitly reports false provenance and verifies
all other receipt fields identically.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v4.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v4-fixture
```
Full original source replay:
```sh
python3 tools/replay_native_linux_sched_values_v4.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v4-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```
The ten source directories follow the V3 contract. All or none are required,
and build location must be fresh and outside source tree.

Dedicated disposable negative controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v4.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v4-negative
```

Dot read actual prior remote head 359b9634f7a430701af77a25b51608be4ff35f47
and verified all 258 changed-path Git blobs against local bytes. Full original
37/37 and fixture-only 37/37 cold replay passed, with five V4 controls.
The aggregate count 838,038 includes overlapping comparisons and some invalid
domain/shape counters; it is not a unique C sample count or kernel-wide
coverage. No actual task scheduling, kernel state, CPU topology, hardware,
privileged operations, or production adoption is claimed.
