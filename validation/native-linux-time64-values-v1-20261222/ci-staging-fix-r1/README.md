# Time64 CI staging and evidence preservation repair

This packet changes only the existing time64 workflow and its source/model Make recipe. It does not add a duplicate workflow and does not change the original native restore, build, run or verify command bytes.

## Why the change is needed

The original Make recipe directly ran the source interpreter in the full checkout. Its source_snapshot(ROOT) reads and copies every physical file, including Git metadata. The original workflow did not disable checkout credential persistence and uploaded hidden evidence files. The repair uses the already published isolated staging entry for both modes and explicitly disables checkout credential persistence. No credentials or real .git/config file were read in this work. This is a source-level risk finding, not a claim that a particular hosted artifact exposed a credential.

## Changes

- Checkout and upload actions use official repository commit identities verified by complete action.yml reads.
- Checkout has persist-credentials: false.
- Push and pull_request contain the same 37 paths: all original native triggers plus the exact 15 source/model inputs and the entry path.
- The unchanged published entry cc42253e753cd72628273e729af1c84e334ea2a7 stages 14 source files or 3 model files.
- Models and source use distinct fresh values-models and values-source output directories.
- Each outer command records its exact NUL-delimited argv, cwd, stdin policy, actual return code and complete stdout/stderr. Missing report.json and nonzero exit both keep the target failed. Both modes retain their own results.
- Existing native restore/build/run/verify commands and all workflow run bodies are byte-identical.

## Verification scope

The final mac validation has six passing checks. It parsed the entire YAML, compared the complete allowed delta, inverted the Make recipe to recover the full original file, checked all 15 entry-pinned inputs, ran two real make -n commands against only the fragment and two real sh -n syntax checks, and checked the failure-retention source structure. One command case used paths containing spaces. Neither output sentinel was created.

These are static and dry-run results. No time64 entry, source suite, compiler, decoder, gate, native subject, guest or workflow operation was executed. Failure-retention scenarios were examined statically, not represented as live workflow tests.

The first candidate failed its whole-recipe inverse because JavaScript replacement collapsed doubled dollar signs. That attempt reached zero make/shell subprocesses. It remains fully preserved, and the corrected candidate uses a separate directory.

The driver's optional generic include guard contains a double-escaped regex. Whole-recipe inversion and full source review establish no include/recursive recipe for this exact candidate. No generalized regex-proof claim is made; the original driver/report were not edited or rerun.

## Evidence

The archive includes both complete candidates, original source bytes, official action inputs, the fixed entry and its source inputs, full before/after tables, all five original job requests and authoritative status/streams, complete make/sh dry-run command records, and original Git create responses. The manifest and readback verify every archived regular file's bytes, digest and mode. Archive PASS means integrity only.

The source repair is based on f85984a3ce615f07dbb1fa1f8d052d16742bb225. Repository publication and any normal push-triggered hosted result are separate from this packet.
