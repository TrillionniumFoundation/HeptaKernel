# Ordinary native Linux scheduler values replay suite V5

Adds four independently accepted copied CFS refill, amount assignment,
linked bounded ordered budget sequence, and account/debit projection tranches
to the immutable V4 suite. V5 cold-replays all 41 tranches, verifies every
new full-source receipt byte, and requires the prior committed V4 aggregate
report byte-for-byte identical. The fixture-only mode explicitly reports false
full-source provenance, otherwise receipt fields must match.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v5.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v5-fixture
```
Full original source replay:
```sh
python3 tools/replay_native_linux_sched_values_v5.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v5-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```
All ten original folders follow V4's contract, or no original folders.
Build location must be fresh outside source tree.

Disposable fail-closed controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v5.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v5-negative
```

Dot read previous remote head 54b50b28b4ebc062d4641334a8c9db65021a260d
and verified all 286 changed files against local Git blob bytes.
41/41 full and 41/41 fixture cold replays passed, five V5 negative controls
rejected. Aggregate count 880,477 includes overlapping observations and some
invalid-domain/shape counters, not a unique C sample count or complete Linux
kernel coverage. CFS callback intents are explicit local values, not actual
timer, throttle, scheduling, group or privilege operations. Production unchanged.
