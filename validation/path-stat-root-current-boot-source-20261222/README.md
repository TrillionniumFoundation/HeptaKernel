# Explicit current103 boot-control source qualification

The 11 source/admission/replay-comparison tests passed on primary with their
source bytes unchanged during the run. Raw argv, exit code, stdout and stderr
are retained. The full Makefile parsed for source, build and saved-verification
targets; all shell blocks in the nine-step CI workflow passed syntax checks.

These tests cover the exact original control-source pin, early legacy/transport
refusals, execution-scope flags, strict counts, saved-mode isolation, complete
nested receipt comparison, changed binary/JSON values, extra files, symlinks,
missing references, stale receipts and duplicate JSON keys. Their artifact
blobs are synthetic byte-comparison fixtures, not native HIA or guest images.

The new adapter connects the unchanged original boot-stack cohort to a fully
verified current103 observer view. That full-image cohort has not executed in
this source-only record. Its intended five positive controls, 48 refusals and
42 assembler invocations require a separate completed build and saved replay.
This evidence records zero HIA compiler calls, native owner calls and guests.
The archived inputs retain their actual primary paths. Full Linux stays HOLD.

The source working copy retains the 3db82b4 ancestor snapshot with the
9c50b01, 7525653 and 0243ea7 additions plus this boot-control adapter. The
concurrent 6ee9679 bootstrap-input preflight and d0d9f99 ext2 directory
commits are preserved in the Git parent history; they are not part of this
recorded frozen-source test run.
