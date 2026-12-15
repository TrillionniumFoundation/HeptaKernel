# TLS timer standalone compile-only CI

This workflow is authored to compile the new versioned timer using the
existing released kernel-tlb compiler. It does not load or call the timer,
assemble the 103-object image, start an emulator, or run a fault experiment.
A source checkpoint is not a successful workflow result.

## Exact stages

The isolated workflow is `.github/workflows/native-hia-tls-timer-compile.yml`.
It accepts manual dispatch or pushes only on `codex/hia-tls-timer-compile-*`.
Its own-ref concurrency group preserves an already running execution.
No main, PR or aggregate-runtime workflow is replaced.

1. Read the exact Hepta source at
   `565ee9bb13c06e6aaf748611747617379b76c4c2` under the already ignored
   `.toolchain` directory, and require clean project and upstream trees.
2. Run the unchanged `bootstrap_hia_kernel.py` with its original released
   lock. There is no candidate-mode fallback, lock regeneration or compiler
   substitution.
3. Use its `compiler-rebuilt-2` for two identical empty-PATH compiles of
   the exact new HIA source. Bind raw and symbol-adapted objects, all
   non-string metadata, whole text, sealed static link and original stack
   budget through the new component builder.
4. Start a separate readback process. Recheck every compiler/tool/source
   and output, rederive the full direct-call stack proof, and require
   the exact artifact set.
5. Record exact project source Git blobs, pinned clean upstream tree,
   both phase stdout summaries, source snapshots, complete native report
   and standalone stack receipt. Retain the complete run directory even
   if any stage fails.

The recorder checks `native_report` against the actual report identity
and copies the measured `native.stack` receipt exactly. It rereads all
current and saved inputs and independently hashes their Git blob bytes.
Source and artifact counts are calculated from the actual inventory.
The workflow, recorder and this document are explicit component source
inputs; they are not omitted from custody or added to a frozen producer.

## Scope of a future successful result

Status `COMPILED` means two native compiler outputs plus static observation
of one raw kernel object. The image is never loaded with CDLL.
The standalone bound remains `3 * (8 + C) + 4096 <= 65536`; it is not
the IRQ bound `3 * max(168, 184 + C) + 4096 <= 262144`.
Original five helpers and nine service blocks must remain byte-identical.

New timer provider calls, privileged host calls and guest boots remain
zero. The preexisting compiler bootstrap's own qualification is recorded
separately. No ordinary or mixed prelink admission is fabricated for the
raw kernel object.

The 103-object callback/publication, physical roots, all four image stack
proofs, complete callback IF-exclusion proof, original regression matrix
and normal CPL3 timer/SET_GS guests remain separate requirements.
Task authority, nonzero-GS runtime compatibility, default syscall158 and
general Linux acceptance stay unqualified.

## Required workflow identity

The existence of this workflow in a commit, or successful creation of a
branch, does not establish that a compile run occurred. Record the actual
`Native HIA TLS timer compile only` run for the exact source commit and
branch, its job, and the final conclusion. Successful producer or caller
workflows at the same commit do not qualify this standalone timer.
Until that dedicated result exists, compilation, native stack measurement
and source/output readback remain pending. A later matching-path push must
preserve the complete released-compiler pipeline and its original budget.
