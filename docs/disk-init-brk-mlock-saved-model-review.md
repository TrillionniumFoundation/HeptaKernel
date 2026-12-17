# Saved brk mlock model: independent data audit and Python selection

The frozen data reviewer `d3221026b94350dc324115cfa51ac60d59318691` completed a local audit of the existing 2,474-case source-model transcript. Its original 25,348-byte report is preserved as `validation/brk-mlock-admission-source-model-8180/saved-data-review-01/independent-review.json`, together with the original stdout and empty stderr. This run added zero HIA-model, compiler, linker, emitted-subject, provider, library or guest calls. The original model report, complete compressed transcript and original delivery manifest are unchanged.

The data reviewer independently reconstructs the finite fixture inventory and integer expectations, checks saved complete-before allocation and guard bytes, validates saved after identities/equality observations, and checks operation/call/CFG conservation. It verified 32 input files and all 2,474 existing rows: 739 retained-prefix cases and 1,735 additional cases. The raw report records 101,726,402 compared root bytes and 316,224 redzone bytes in the original campaign. Those numbers describe the saved campaign, not newly interpreted HIA calls.

The transcript contains complete before bytes and after identity/equality observations; it is not a second complete after-hex transcript. Per-case ordered access-event digests are preserved and format-checked, not independently replayed. Finite coverage does not establish native behavior, authenticated process/MM ownership, physical capacity, placement, runtime activation or full Linux compatibility. Full-system acceptance remains HOLD.

## First CI attempt

[Run 49953836877](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49953836877), job `153972029621`, used exact source `ffddc971549a7406ed16d7bdcf4b7b43ee735653` and Python 3.11.18. The one data-review child exited 1 at the unchanged original-prefix AST fingerprint gate. This is a Python AST representation mismatch, not evidence that the HIA source or original 2,474-case campaign failed. The artifact upload succeeded, producing artifact `17072006528`.

The original job log and all five exported files are retained under `saved-data-review-01/ci-failed-49953836877/`. Each exported file was reassembled from every canonical base64 log part and compared byte for byte with the saved raw file, including both empty stdout and the original failure stderr. The log explicitly reports `review/review.json` missing. No review report or PASS result was fabricated for this failed attempt. The API metadata snapshot is separately labeled; this sealing step did not download or claim independent byte verification of the entire artifact ZIP.

## Explicit Python 3.12 selection

An already completed, static AST diagnostic using the current Python 3.12.16 reproduced the original recorded 13-node selection digest `05cb7b50e4226f207e332e22b265d1ff94bbcff867d33c39b0cb44ce369e70e5` from exact prefix source `0806789525a18f522a9d1ee62b5c33a820eb420c`. Its original report and complete 42,416-byte selected-AST text are retained under `saved-data-review-01/python-compatibility-01/`.

This observation proves compatibility of the current Python 3.12.16 AST representation with that frozen gate. It does not prove the interpreter version used for the original model campaign. The local successful reviewer command is attributed separately from the parent's observed tool session; its invocation note is retrospective, not a fabricated original process receipt or timestamp.

The workflow change replaces only two `3.11` strings with `3.12`: the step name and `python-version` value. The complete inverse substitution restores the original workflow bytes. The pinned setup-python action, Ubuntu runner, reviewer, launcher, manifest, source hashes, AST digest gate, branch/path triggers, permissions, command and artifact upload remain unchanged. This batch does not claim a successful new CI run or trigger a rerun itself.

The additive delivery manifest binds every file in this batch. Sealing only reads, copies, hashes and parses ordinary data; it does not rerun the model or reviewer.
