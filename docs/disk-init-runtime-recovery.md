# Recovering an interrupted runtime101 build

The explicit tool, `tools/recover_disk_init_runtime_build.py`, resumes report
reconstruction and verification after the fixed original runtime101 builder
completed compilation, linking, and its callback stack proof but was killed
while its root report still said `BUILDING`. It preserves the failure and
reuses the retained objects. It never calls the original build function.

**Qualification scope:** this reusable implementation has synthetic protocol
tests. It has not completed recovery of a real native graph. Separate external
drivers from the December 2026 investigation are separate evidence and do not
qualify this implementation. The tests invoke zero kernel compilers, linkers,
native subject entries, or guests.

## Supported inputs

The builder is the original `tools/build_disk_init_runtime.py`, SHA-256
`18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4`.
Its fixed 554-source closure is
`compatibility/disk-init-wait4-nochild-default101-source-closure.json`,
SHA-256 `aa96c6aa3f498bd7c658261ca3160e4ad5f33e49464332169f930eea6fcc2fc6`.
There is no CLI option to replace either pin or skip verification.

The baseline repository, build output, and recovery output must be separate,
canonical absolute paths. The build must retain:

- Its original runtime101 `BUILDING` report, 554 source receipts and input
  copies, with runtime qualification false and full Linux acceptance HOLD.
- Its complete native report and all 101 distinct retained objects, link
  receipts, both ELF images, observer object, and callback stack proof.
- The six original host tools and every external file receipt. The historical
  Python command can contain a symlink, but it must resolve to the recorded
  canonical interpreter; the original command text remains preserved.
- Adjacent `execution.json` with status FAIL and exit code -9, plus the
  original `stdout.log` and `stderr.log`, for exactly this source and output.

The complete build tree is bound by file bytes, sizes, paths, and modes. Internal
ELF section receipts are left to the original verifier; they are not mistaken
for whole-file receipts. Hard links are permitted, symlinks are refused.

## Use

From the repository containing this tool, choose a new recovery directory:

```sh
python3 -I -S -B tools/recover_disk_init_runtime_build.py \
  --baseline-repository /absolute/path/to/original-source554 \
  --build-output /absolute/path/to/failed-run/build \
  --recovery-output /absolute/path/to/new-recovery
```

An existing recovery directory is refused by default. To resume, use the same
three paths and append `--resume`. Missing or changed inputs, driver
changes, another build path, checkpoint gaps, or an incomplete success chain
are refused. Keep the driver at its original location during recovery.

The standalone Make file is not included by any default build:

```sh
make -f tools/disk_init_runtime_recovery.mk test-disk-init-runtime-recovery

make -f tools/disk_init_runtime_recovery.mk recover-disk-init-runtime-build \
  BASELINE_REPOSITORY=/absolute/path/to/original-source554 \
  BUILD_OUTPUT=/absolute/path/to/failed-run/build \
  RECOVERY_OUTPUT=/absolute/path/to/new-recovery
```

The corresponding resume target is `resume-disk-init-runtime-build`.
`RECOVERY_PYTHON` selects the controller; workers always use the original
recorded interpreter with `-I -S -B` and assertions enabled.

## Stage and publication rules

| Stage | Work | Required completion |
| --- | --- | --- |
| reconstruct | Reevaluate the exact original initial report and later AST expressions, including original assertions and stack bindings | Complete ordered expression chain and reconstructed BUILDING report |
| verify-one | Run the original unmodified verifier in an isolated process | Complete return and bound process/report receipt |
| manifest | Evaluate the original completion fields and original manifest helper | External candidate; BUILT here alone is not publication |
| verify-two | Run the original verifier against the candidate in a different process | Complete return and unchanged candidate |
| publication | Publish the exact verified bytes by same-filesystem atomic replacement, then fsync file/directories | Four linked successful stage receipts and immutable publication intent |

The driver, builder, source cohort, tools, and retained artifacts are checked
before and after stages, on resume, and before publication. Directory locks cover
both build and recovery outputs. Workers inherit and confirm the locks so a live
orphan worker prevents another controller from resuming the same build.

Original failure files are snapshotted without rewriting their history. The
callback proof is serialized privately and compared with the retained complete
bytes. The original manifest helper does write the build's root artifact manifest;
this is the sole controlled derived build output before report publication.
Any prior manifest is snapshotted. A manifest or candidate cannot supply a verifier
pass.

Original observer nm logs share a filename with a later link log. Recovery keeps
the historical commands journal and rereads the retained observer with the pinned
nm and objdump, requiring the historical stdout/stderr digests. It does not silently
replace old receipt fields with the later overwritten logs.

Only bound nm/objdump subprocesses are permitted in workers. Executable lookup
uses the subprocess cwd and PATH, then resolves and compares the full recorded
identity. Other process launches, compilers, linkers, objcopy, shells and emulators
are refused.

## Crashes and accounting

Each attempt has a fresh directory and an intent. Failed attempts preserve their
logs and execution journal. Successful stages bind the entire attempt tree,
predecessor receipt, driver, child result, report and complete expression tip.

Each expression stores a value checksum as well as its predecessor digest. This
also detects accidental changes to the last uncommitted checkpoint, before a new
worker starts; it is not a defense against an owner rewriting the whole journal.
Resume uses only a contiguous valid expression prefix. A verifier interrupted
before its success receipt runs again from the beginning. In particular,
`committed_original_verify_runtime_passes=2` counts the two verifier stages
in the committed chain, not every attempt. A controller can die after a worker
returned but before its stage receipt; the tool therefore leaves the exact
all-attempt verifier-pass total unknown. Compiler/linker/native/guest counts
remain zero throughout recovery.

Atomic journal writes use an explicitly owned `pending` directory.
Interrupted temporary bytes are retained but never read as checkpoints. Unknown
files elsewhere in the strict journal layout are refused. Initialization killed
before a complete control/ownership record is refused; preserve that directory
and choose a fresh one.

If publication renamed the report but died before writing `published.json`,
resume requires the exact candidate, complete success chain and publication
intent, then finishes the receipt without replacing the report again. No partial
report is published. Filesystem atomic rename and directory fsync are required.

## Diagnostics and limits

Workers retain fatal-error tracebacks. Periodic traceback requests are disabled:
an independent AST/pathlib probe on the retained Python 3.12 interpreter exited
with SIGSEGV (-11) when repeated traceback requests were active, while its
fatal-only control completed. Both probe runs and the interrupted real prefix
verification are retained in
[`validation/runtime101-fatal-only-diagnostics-20261222`](../validation/runtime101-fatal-only-diagnostics-20261222/).
The real prefix failure is preserved separately; the probe executed no kernel
verifier or native subject. Only the two periodic-diagnostic calls were removed
from this helper. The original verification and publication checks remain intact.

The controller samples Linux /proc every five seconds for RSS/HWM, available
memory, child CPU ticks, and the
shared oom_kill counter when readable. A sampled peak is a lower bound; shared
OOM counters are not attribution to this worker. Exit -9 alone does not prove OOM.
There is no verifier timeout or retry that skips an original verification check.

Use an exclusively controlled trusted workspace. Advisory locks coordinate this
tool's processes but cannot prevent unrelated writers. Receipts detect input drift;
they are not an external custody mechanism against an owner replacing the whole
journal. No coverage/default source files or old builders are changed by this tool.

The protocol tests include a small synthetic child deliberately killed between
file fsync and atomic publication, failed verifier stages, mutated inputs,
checkpoint reuse, publication crash recovery, missing ownership, process identity,
PATH resolution and diagnostic persistence. Fake artifacts and modeled verifier
fields exist only inside those tests and never count as kernel qualification.

## Implementation provenance

An earlier cloud draft passed 21 synthetic tests before its environment was lost.
Its temporary filesystem is no longer available. This version was reconstructed
from the complete code and review findings retained in the conversation, in a
new isolated ai395 checkout based on commit
`eda808f21d2e3be043b4dac146cc4eb90313e7af`.
It is a new reviewed/tested version, not a claim of byte-exact recovery of the
lost cloud files. No historical frozen report was rebound to this checkout.
Real-graph execution of this reusable driver remains a separate qualification
step, regardless of the synthetic test result.
