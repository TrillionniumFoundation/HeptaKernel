# Explicit bitmap source checks

These two targets run ordinary Python source checks from canonical repository
files. Invoke the independent Makefile with an explicit target. They are not
dependencies of the root Makefile, all, test, a native build, or a guest target.

The entrypoint code is based on commit
e9d8844d5f0ed5923de7679b348f1368c813fbae. Constructing this candidate does not run either entrypoint. A previous
successful frozen SOURCE run qualifies its original inputs and driver; it does
not establish a result for this new entrypoint.

## Commands

Run from the checkout root, choosing a different fresh absolute output directory
outside the checkout for each invocation:

    make -f tools/linux_bitmap_source.mk test-linux-bitmap-bitremap-adapter-source \
      BITMAP_SOURCE_OUTPUT=/absolute/fresh/bitremap-adapter-source

    make -f tools/linux_bitmap_source.mk test-linux-bitmap-weight-and-source \
      BITMAP_SOURCE_OUTPUT=/absolute/fresh/weight-and-source

BITMAP_SOURCE_PYTHON selects the Python interpreter. BITMAP_SOURCE_ROOT may select
a canonical absolute checkout root. Python must support the existing frozen
tests and run with the supplied -I -S -B flags and assertions enabled. The
Makefile help target prints usage and runs no source suite.

## Bitremap adapter: sixteen data controls

The launcher reads the original pinned controls as data and extracts its exact
73-entry FROZEN_INPUTS literal. It adds the three already-frozen adapter,
controls and inverse identities, verifies all 76 canonical files, and copies
them without changing bytes or permissions into OUTPUT/source. No source
module is imported during this preparation. A changed, missing, symlinked or
multiply linked source input is rejected.

The complete functional main, Audit class, RecordingResult, snapshot helpers
and streaming JSONL identity code come from the actual SOURCE16 auditor
044a6bae8535ed248657a41bf51b0aeaccde4b3b. They remain unchanged. The added
repository entry prepares the exact inputs and selection, measures the current
cleanup standard library, sets an output-local TMPDIR, and calls that original
main once in the same isolated Python process. Current standard-library
identities are evidence for this invocation; they do not inherit a previous
machine's identities.

The declared functional read set remains precisely the original 76 inputs.
Only the original four project modules may load. The suite retains all sixteen
methods and all four complete lists: 36,432 observations, 1,024 goldens,
234 synthetic refusals and 460 strict JSON-domain refusals. These are required
counts, not evidence of a new execution before the entrypoint is actually run.

Output contains entry.json, selection.json, inputs.json, the isolated source
tree, and run/. The unchanged auditor writes run/report.json, stdout.txt,
stderr.txt, observations.jsonl, goldens.jsonl, refusals.jsonl, domain.jsonl and
a complete source snapshot. entry.json deliberately records
PREPARED_NOT_YET_RUN; only run/report.json and the process exit determine the
suite result. Failure details and failed outputs are retained.

The controls use the original cases, independent reference and selected pure
validator functions. They do not execute SOURCE20, the HIA VM, the complete
private/native runner, a compiler, a decoder, a library, or a guest.

## WeightAnd: twenty source controls

The second target directly invokes the unchanged canonical
tests/test_linux_bitmap_weight_and_v1.py --output CLI. That CLI already prepares
its isolated import path and requires a fresh canonical output directory
outside its source root. It retains the original 63 source inputs, twenty
methods, complete before/after snapshots, source interpreter counters, six
JSONL streams and report.json.

Its report explicitly distinguishes declared source snapshots from an
independently audited functional read closure. This target is a convenient
canonical source-suite entry, not a reproduction of the separately frozen outer
PREP/SOURCE qualification. The author module is a check()/source_paths()
library; it has no separate command-line entry.

Both routes retain all original source and VM limits. The source scheduler's
memory, timeout and process policy remains an external execution decision; these
Make recipes do not start or grant any later native stage. The shared time64
native runner, its identity-bound Makefile and integration plan remain unchanged.

## Recorded Bitremap entry validation

The repository launcher was executed once through an isolated Python process.
The complete report records all 16 methods passing, with zero errors and zero
failures, all 76 source inputs unchanged, and exactly four project modules loaded.
The four complete observation lists contain 38,150 rows in total; their reported
byte identities match the earlier qualified Bitremap adapter source run.

The launcher file and its physical readback were verified before this execution.
The preparation receipt remains `PREPARED_NOT_YET_RUN`; the successful process
exit, complete logs and `run/report.json` establish the test result. The report
has Git content identity `840cdabd064cb609287d459951d5ce924d55af88` and
SHA256 `e7d38bfa8c5fed2f8ef90453eef50f060ef5909fb827a9ea80b343f97152e89a`.

The preserved original captures and replay instructions are collected under
`validation/linux-bitmap-repository-source-entry-v1/source-r1/`.
This execution validates the Bitremap adapter target. The WeightAnd Make target
continues to invoke the existing source suite directly.
