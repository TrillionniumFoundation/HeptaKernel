# Native bitmap Make entry and worker recovery — 2026-12-30

The root Makefile now exposes four complete, explicitly named ordinary-native
campaigns and their saved-only replay routes. The targets call the exact original
drivers already qualified in the word-access, parser, weight-from and weighted
OR/XOR batches. The root default still selects `production-kernel`, runtime102.

See [the usage guide](../../docs/native-linux-bitmap-make-v2.md) for compiler,
output-path and replay arguments.

## Actual verification

The route review invokes GNU Make itself for every target through both the root
Makefile and the standalone fragment. All **16 dry-run routes** pass. It checks
the source/model/reference checks, all three qualification stages, distinct
component directories and argument preservation for paths containing spaces.
The word-access target explicitly selects its existing `bitmap_value` reference
tests. The saved-only targets expand to one replay command and require no
compiler arguments.

The review then performs one actual root-Make invocation:

```sh
make replay-linux-bitmap-word-access-v1 \
  HIA_BITMAP_REPLAY_REPORT=/tmp/heptakernel-0095-bitmap-word-native-r1/report.json \
  HIA_BITMAP_REPLAY_WORK=/home/agent/heptakernel-0095-bitmap-make-r1/replay
```

That invocation completed in **12.353 seconds**, exited **0**, and produced
empty stderr. Its original native report is unchanged. The audited replay
rechecks **19,026 HIA observations** and **18,301 original C observations**,
including the complete ordinary/protected records and their retained-state
histories. It permits **18 original complete-text static decodes** and records
zero rejected execution attempts, new subject calls, library loads, compilers
or guests. The owned process group was cleaned before its leader was reaped.

This verifies the exposed Make route against an existing complete qualification.
It does not count the replayed observations as new native execution, and it does
not claim another complete execution of the four component campaigns or a hosted
CI result.

## Recovery after the local worker was replaced

The local execution environment went offline and was replaced during continuing
work. Its temporary directories were absent on the new worker. The published
source and evidence remained in GitHub at `b05f3d63950cafef55fd60b5ec5aa5b6892d91ed`.
The separate desktop memory-runtime job continued running.

The pinned ordinary compiler capsule was first restored. The word-access archive
was then read completely from its published version:

| Item | Checked value |
| --- | --- |
| Compressed archive | 6,517,936 bytes |
| SHA-256 | `88aa4d79220c94443bb75cea7645c03c7245f09f95163901af2398c2bdff1c15` |
| Regular archive members | 706 |
| Complete uncompressed file bytes | 34,950,136 |
| Unique restoration destinations | 696 |
| Existing files left unchanged | 135 |
| Absent files created | 561 |

`restore-original.py` checks every member's complete bytes, mode and name against
the pinned manifest before writing. It checks every existing destination before
creating absent files, rejects differing existing content or permissions, and
rejects symlink paths. Duplicate archive projections must agree exactly. Every
destination was reread after creation. Recovery executes no retained program.

The subsequent actual saved replay above demonstrates recovery on the new worker
at the **original absolute paths**, with the required external tools available.
Path relocation and an archive containing every external host dependency are
separate, untested properties. The original component publication remains an
unchanged record of its earlier campaign.

## Retained files

`restore-original.json` lists the original-path restoration results.
`entry-review.json` retains all 16 expanded routes, the source identities and
the actual Make process result. The exact Make command, stdout, stderr and
process record are retained beside copies of the new replay report and its
complete execution-audit log. `original-retention/pack.py` is the unchanged
packing source restored from the original archive; it is not executed here.

No whole-Linux obligation or default-runtime acceptance is promoted by this
entry-point and recovery result.
