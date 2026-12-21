# Current TLS checker binding, 2026-12-21

This campaign repairs the current canonical stack-checker identity in the typed-buffer archive preparer, the current kernel TLS and typed-buffer producers, and the TLS SET receipt collector. It does not change an archived checker, release lock, original compiler, machine-code object, or stack-budget policy.

The original CI failure was reproduced against the real, clean seed checkout `186f95939a37f129497d0369aee9e545f5a87870`: the old consumer required the canonical checker SHA256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`, while the current consumer source tree contained the reviewed checker from `fba02a1034d27ef17ffe0278192a88a1589c9903`, SHA256 `5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb`. The complete checker change is retained in `checker-change.patch`. It adds the REP regression source and accepts the two explicit/implicit Binutils operand renderings for four exact REP byte encodings. The other analysis branches and stack policy are unchanged.

The independent typed-buffer checker remains SHA256 `9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`; the typed TLS checker remains `5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895`. The buffer report now truthfully sets `legacy_stack_checker_byte_identical_to_released=false` and records the reviewed current commit.

## Actual completed observations

| Campaign | Observations |
| --- | --- |
| Seed archive binding | 3 positive and 11 negative controls; 665 archive members, 66 historical inputs, and 664 retained original files reread |
| Current kernel TLS producer | Four identical native compilers; 745 ordinary subject calls; 209 current source inputs and 1,569 artifact files independently reread |
| Current typed-buffer producer | Four identical native compilers; 745 ordinary subject calls; 68 current source inputs and 630 artifact files independently reread |
| Kernel-segment prerequisite | Four identical native compilers; 128 selector calls, 256 independent oracle calls, 35 original objects and 20 refusals |
| Signed stack normalization | 3 admitted and 5 refused controls |
| Exact REP decoder regression | 12 positive and 32 rejected controls |

The two 745-call producer campaigns are distinct executions. Prerequisite, decoder, archive-binding and saved-replay observations remain separate. The archive controls and independent final saved readback invoke no compiler, subject or guest.

The frozen typed checkers require the original decoder rendering. A first attempt with host Binutils 2.46 was rejected; it is not counted as a passing campaign. The successful runs used a private Binutils 2.44-3 extraction from the signed Debian snapshot `20261204T015000Z`. The release signature, package index, seven package hashes and actual tool hashes are retained in `private-binutils-report.json.gz`. No system package was modified.

## Retained evidence and scope

`publication.json` binds each proposed source file to its previous and current Git blob and SHA256, and binds all eight complete report files to their uncompressed and gzip identities. Gzip payloads use a zero timestamp. `saved-readback.json` records the independent final source and artifact reread; `checker-binding.json` identifies the reviewed historical and current checkers. These are report capsules, not a replacement for the complete native output directories recorded inside them.

The new `tests/test_x86_tls_seed_archive_binding.py` executes the real preparer and its saved verifier against a pinned clean seed checkout, then rejects changed current/typed checker sources, saved compiler/archive bytes, report fields and an extra saved output. The TLS SET workflow runs those controls before its existing preparation and qualification steps.

This batch contains no new privileged host call, guest boot, physical/task-ownership proof, syscall 158 default-runtime integration or whole-Linux qualification. `runtime_qualified=false`, `full_hia_rewrite_complete=false`, and `full_linux_acceptance=HOLD` remain explicit.
