# Frozen runtime101 recovery: retained failure

This capsule retains the complete first actual attempt to finish the original
runtime101 tail from its frozen 101-object native build. **The recovery failed.
No recovered runtime was published, neither full original runtime verification
completed, and runtime105 was not built or booted. Full Linux acceptance remains
HOLD.**

## What actually ran

The unchanged original native verifier passed, followed by the unchanged
assembly, disassembly, undefined-symbol and 25-relocation checks. The original
linker, undefined-symbol check and ELF conversion each returned zero. Both new
ELF forms are byte-identical to the original interrupted images. The link worker
then exited with signal 9 before the original recursive `linked_binding`
returned. Its raw stdout and stderr are empty. The stage did not reach its
7,380-second deadline, and its supervisor recorded no exception or cleanup
error. The signal cause is unconfirmed.

The native stage completed in 103.853 seconds and assembly in 4.589 seconds,
including supervision. The failed link stage lasted 278.984 seconds. The
controller recorded a 148,552 KiB peak RSS and a 349,472 KiB maximum reaped-child
RSS; these measurements do not establish an OOM cause. No HIA compiler or guest
was launched by recovery.

## Preserved evidence

`raw-evidence.tar.xz` contains all 600 files of the failed new recovery tree,
plus four original source-review, source-check, static-call-graph and failure
diagnosis records. This includes the new worker copy, recovery source snapshots,
all 556 original runtime source snapshots, the frozen native report, original
pre-failure link/proof snapshots, complete stage commands and logs, and both
newly linked images. `manifest.json` records every archived source identity,
file mode and original timestamp. The archive was reread member by member and
every byte hash and mode was checked; the receipt is `archive-readback.json`.
Archive member timestamps are normalized, while original timestamps remain in
the manifest.

The final readback matches all 22,360 original interrupted-tree files, totaling
691,486,447 bytes, including their modes and file modification timestamps. The
old tree was not changed. The complete old native object/artifact tree is an
**external dependency**, not duplicated in this capsule; its full original
inventory and native report are included. A separate complete interrupted-build
checkpoint also preserves the surrounding entry failure records. Its original
archive identity is recorded in `summary.json`; subsequent recompression must
retain an independently checked identical tar byte stream.

Continuing original verification requires the external original tree and its
recorded paths. This archive is a complete record of this failed recovery
attempt. It does not establish a successful build or guest qualification.

## Source and test scope

The independent source review reconstructs the entire original post-native AST,
including all 40 report-update fields, four original stack expressions and both
final original verification calls. The earlier nine-test run passed in 1.038
seconds and retains its session tool transcript. A subsequent independent root
run passed the same nine protocol tests in 3.339 seconds; its exact command,
source identities, exit code and complete original stdout/stderr are retained
as `protocol-root-r1.json`, `protocol-root-r1.stdout` and
`protocol-root-r1.stderr`. These three files are separate capsule members outside
the unchanged raw archive and are bound in the manifest. The two actual test
runs remain separately recorded. No test or review count is treated as native
runtime, guest or whole-Linux qualification.

The failure remains available for further diagnosis and comparison with a fresh
full production run on an independent runner. No validator was replaced, no
failed report was relabeled, and no stack or image gate was removed.
