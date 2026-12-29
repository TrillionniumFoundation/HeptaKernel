# Ordinary native Linux scheduler values replay suite V3

This adds seven independently tested copied priority, entity lag, deadline,
linked EEVDF update, protection slice, candidate-ID and linked candidate-ID
tranches to the unchanged V2 suite. V3 invokes the V2 entry point in a fresh
subdirectory and requires the corresponding previously committed V2 aggregate
report to be byte-identical. V2 independently protects V1. Full-source mode
requires exact byte equality of all regenerated receipts; fixture mode allows
only the explicit full upstream provenance flag to differ.

Fixture replay:

```sh
python3 tools/replay_native_linux_sched_values_v3.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v3-fixture
```

Full-source replay:

```sh
python3 tools/replay_native_linux_sched_values_v3.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v3-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime \
  --priority-original /path/priority --lag-original /path/lag
```

The first eight source folders are specified by V1/V2. Priority contains
cpupri.c, cpupri.h, rt.h, uapi-sched.h, Kconfig.hz; lag contains
vdso-jiffies.h, vdso-time64.h, minmax.h. The original sources and exact
fixtures are bound by the dedicated locks. All ten or none must be supplied.
The build destination must be fresh, outside the source tree.

Dedicated negative tests:

```sh
python3 tools/test_replay_native_linux_sched_values_v3.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v3-negative
```

Verified on Dot: all 230 changed path identities at previous remote head
46ff865419f2bac9ebfcb8ec396808316259ad62 match the local source tree.
33/33 full and 33/33 fixture replays passed, plus five V3 fail-closed controls.
Aggregate comparison count sum 806,354 includes overlapping observations and
some invalid-domain/shape counters, not unique C cases or a kernel completion
fraction. No actual task scheduling, privileged operation, production adoption,
or kernel-wide acceptance is asserted.
