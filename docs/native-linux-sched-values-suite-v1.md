# Ordinary native Linux scheduler values replay suite

One explicit entry point now replays the 20 already qualified ordinary HIA scheduler value tranches in this draft. It uses the exact previously qualified disjoint compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07. Every test is executed in a fresh external build directory; any compiler failure, candidate/reference/model disagreement, guard failure, missing required negative control, or difference from the committed receipt stops the suite. No existing candidate source or receipts are changed by replay.

Fixture-only replay (no full upstream source working copies required):
```sh
python3 tools/replay_native_linux_sched_values.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-fixture-replay
```
Full original-source replay:
```sh
python3 tools/replay_native_linux_sched_values.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-full-replay \
  --nice-original /path/to/nice-source --fair-original /path/to/fair-source \
  --pelt-original /path/to/pelt-source --deadline-original /path/to/deadline-source
```
The directories respectively contain exact core.c/prio.h; fair.c/sched.h/include-sched.h; pelt.c/sched-pelt.h/pelt.h/math64.h; and deadline.c/deadline.h. The source hashes are in individual locks. All four directories must be supplied together or omitted. In fixture-only mode the already committed extracted bodies/headers are hash-checked and the sole expected receipt field change is full original-source provenance false. Full-source replay expects the exact committed receipt bytes. The pinned compiler must be supplied; host linker/binutils compatibility is also required to regenerate the same linked binaries.

Aggregate negative controls:
```sh
python3 tools/test_replay_native_linux_sched_values.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-values-negative
```
Detect wrong compiler, partial source provenance, nonempty destination, modified saved receipt and corrupt fixture in disposable copies; untouched original checkout.

Dot reran the full source suite 20/20 and separately the fixture-only suite 20/20; exact receipt equality as defined above for every tranche. The 522,766 sum of cohort counters is **not** a unique number of accepted C examples: some counters include invalid adapter cases and some independently executed suites intentionally overlap/combine earlier arithmetic. Remote Git fetch of the preceding draft head and local hash comparison proved 134/134 changed paths exactly matched the remote tree at that head, before the new aggregate runner. Reports are retained under the suite validation directory. This scoped ordinary scheduler arithmetic suite does not claim actual Linux kernel scheduling integration, performance, architecture beyond the evidenced profile, privileged hardware or production adoption.
