# Ordinary native Linux scheduler values replay suite V6

Adds copied CFS slack-return, threshold/intent, linked slack-return intent,
and five-provider explicit numeric cycle to immutable V5. V6 cold-replays all
45 tranches; its corresponding prior V5 aggregate report must match byte for
byte. Full-source mode requires exact regenerated receipt bytes. Fixture
mode allows only explicit false full-source provenance.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v6.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v6-fixture
```
Full-original replay:
```sh
python3 tools/replay_native_linux_sched_values_v6.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v6-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```

All ten original source folders follow the V5 contract, or none are supplied.
Build location must be fresh, outside source tree.

Disposable fail-closed controls:
```sh
python3 tools/test_replay_native_linux_sched_values_v6.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v6-negative
```

Dot read prior remote head 92ce97c4f4fc7b0775d6ffacf420e9be3696eb45 and
verified all 311 changed path Git blobs against local bytes. 45/45 full
and 45/45 fixture-only independent cold replays passed; five V6 negative
controls rejected. Aggregate count sum 917,700 includes overlapping cases
and some invalid-domain/shape counters, not unique C cases or Linux kernel
coverage. Original C timer and throttle callbacks use local no-action
adapters only, never actual operation; production unchanged.
