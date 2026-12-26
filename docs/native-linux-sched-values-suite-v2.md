# Ordinary native Linux scheduler values replay suite V2

This adds six independently accepted RT, uclamp, clamp-chain, global loadavg, cputime scalar, and cputime sequence tranches to the immutable V1 20-tranche suite. V2 executes the six extension tests then invokes the original V1 entry point without altering its sources or report contract. Full-source mode requires exact receipt byte equality; fixture-only mode allows only the explicit full-source provenance field to be false. The regenerated V1 aggregate report must remain byte-for-byte equal to its previously committed corresponding full or fixture report. Any mismatch fails closed.

Fixture replay:
```sh
python3 tools/replay_native_linux_sched_values_v2.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v2-fixture
```
Full-source replay:
```sh
python3 tools/replay_native_linux_sched_values_v2.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v2-full \
  --nice-original /path/nice --fair-original /path/fair --pelt-original /path/pelt --deadline-original /path/deadline \
  --rt-original /path/rt --uclamp-original /path/uclamp --loadavg-original /path/loadavg --cputime-original /path/cputime
```
The first four source folders are described in V1. The additional RT folder contains rt.c; uclamp contains init-Kconfig, math.h, const.h; loadavg contains loadavg.c/loadavg.h; cputime contains cputime.c/div64.c/types.h. Exact source identities are in their individual locks. All eight dirs or none must be supplied. Use the previously qualified ordinary disjoint compiler and compatible linker/binutils. Build location must be fresh and outside source tree.

Extended fail-closed checks:
```sh
python3 tools/test_replay_native_linux_sched_values_v2.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-v2-negative
```
Reject wrong compiler, incomplete original provenance, dirty destination, new extension tampered receipt and fixture using disposable copies. All prior V1 controls remain available.

Dot independently fetched preceding remote head 10f0e7ce3447a9a966feeb8f83f61df343bb369d, verified all 181 changed local path blob identities against remote tree, ran 26/26 real source-qualified and separately 26/26 fixture-only replays, and detected all five V2 negative controls. Aggregate count sum 638,634 intentionally includes overlapping tests and some invalid domain/shape counters; it is not a unique accepted C sample count or kernel coverage fraction. No actual scheduler or privileged control operations, production path integration or kernel completeness claimed.
