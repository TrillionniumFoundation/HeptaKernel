# Six-component native time regression — 2026-12-23

All six existing time components pass a new build, actual native execution and
separate saved replay after static-admission integration. This recovered-executor
campaign performs **25,691 actual HIA calls**, independently of the ktime campaign.

| Component | Named cases | Actual native calls | Root and guard bytes checked |
| --- | ---: | ---: | ---: |
| values | 2,218 | 4,436 | 788,978 |
| arithmetic | 2,415 | 4,830 | 1,001,665 |
| timeval | 2,058 | 4,116 | 396,494 |
| calendar | 429 | 429 | 0 |
| predicates | 2,196 | 4,392 | 632,756 |
| jiffies | 7,488 | 7,488 | 0 |

Each component has two byte-identical ordinary object compilations, admission
through the original native Core gate, static binding and the unchanged standalone
stack policy. All eighteen build/run/verify commands exit zero. Saved replay adds
no compiler invocation, library load or subject call.

The capsule retains all original commands, stdout/stderr, source inputs, objects,
graphs, decoder streams and observations, plus the exact restored qualified tools.
Its manifest binds 793 files and 48,008,553 original bytes. Every archive member was
reread for complete bytes, SHA-256 and mode. The archive is 1,219,884 bytes; its SHA-256
is `797ce14a9906ca736f412a4181dff009a1869c0927a2387bf5bb45ac9c533a57`.

Build snapshots include the additive ktime registry mapping; this capsule executes
only the six components in the table. Restore archive paths relative to
`/workspace/scratch/0432bc8cea40`. The reader also requires the exact corresponding
repository inputs, retained in the per-build input snapshots.

All observations were generated again after the earlier executor was replaced.
Missing original records from the old executor receive no retained-execution credit.

These are supplied-value ordinary components. Guest executions, live clocks, clock
syscalls and default-kernel integration remain separate. Full Linux acceptance
remains **HOLD**.

See [summary.json](summary.json), [manifest.json](manifest.json) and
[raw-evidence.tar.xz](raw-evidence.tar.xz).
