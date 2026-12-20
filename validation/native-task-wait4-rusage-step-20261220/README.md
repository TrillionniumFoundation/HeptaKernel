# Complete wait4/rusage ordinary native evidence

The fixed 1,958-entry campaign and independent saved verification passed on
local `ca0588dd8649cfbbf30f92f57f8eb9445c7e56b3`. The public candidate is
`6f86ea0d0634414f148a0f3b921b337b2a48580e`; both have complete tree
`ed7c5d8794293656f97ed18bb5801ef7c2a2d68a`.

See [the qualification record](../../docs/task-wait4-rusage-native-20261220.md)
for exact scope, counters, timings and remaining runtime obligations.

`wait4-rusage-native-complete.tar.xz` retains all 3,793 manifest-listed original
payload files and the manifest itself: full source snapshots and producers,
all six native graphs, complete guarded records/journals, both preparations,
the incomplete 18-entry first-run prefix, profiling and cache controls.

The top-level terminal, source, producer and interruption records are exact
copies of corresponding archived records. `archive-receipt.json` binds the
compressed bytes, exact decompressed TAR and complete manifest.

Run the portable verifier with Python 3.12:

```sh
python3 -I -S -B validation/native-task-wait4-rusage-step-20261220/verify_archive.py
```

It checks every member, Git blob, artifact inventory and counter, then replays
the frozen pure model against the full guarded records in an isolated temporary
directory. It needs no original absolute execution paths, loads no subject
library, executes no compiler and starts no guest. `local-verification.json`
records the completed check.

Actual default wait4/getrusage calls, guest executions and real scheduler
sampling remain zero. Full Linux acceptance remains HOLD.
