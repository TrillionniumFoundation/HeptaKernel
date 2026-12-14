# Released compact compiler: observed exact reproduction

[Run 49274113424](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49274113424) / [job 151599662844](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49274113424/job/151599662844) passed on source [58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07](https://github.com/TrillionniumFoundation/HeptaKernel/commit/58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07). The job ran from 2026-12-14T11:45:47Z through 2026-12-14T11:47:43Z; every recorded step succeeded. Native qualification printed PASS with **released: true** at 2026-12-14T11:47:33.5150448Z, followed by the strict released validator receipt at 11:47:33.7534273Z.

The four compact compiler executables each contain 867,375 bytes and have SHA-256 `cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`. All four were produced with empty PATH and returned zero. The first was emitted by the unchanged released disjoint compiler; the other three were emitted by the compact successor. The earlier four 853,923-byte disjoint builds in the same log belong to the prerequisite producer and are not counted as compact rebuilds.

## Exact frozen lock and source comparison

The frozen repository file, generated released-log transcript, released artifact member and historical candidate transcript are byte-identical: **218,668 UTF-8 bytes**, SHA-256 `7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac`. The frozen path is `compatibility/hia-compact/toolchain-lock.json`, Git blob `d8491ce7d990262f4425b27277602d56f01e1ea3`. This directory's reproduced-lock.json is an exact evidence copy, including its final newline; this evidence commit does not update that repository lock.

All **53 source-input entries** agree individually between the original candidate log, released log and released artifact report. Their canonical sorted compact-JSON digest is `7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`, matching the frozen lock. source-input-comparison.json retains all three hashes and the released Git blob for each path. Qualification digest `f6e2fc566ff79463515213dffc9996ea8d2d83572ed808ec7514d285a80bd5b2` was independently recomputed from the stable qualification object.

The [candidate run 49234937402](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49234937402), source `653f795dbb7bd92d63b6f3c0d4271bd4956b2d17`, remains a separate historical result with released:false. Its complete log is retained for independent lock and source-map extraction. The candidate and released runs repeat the same coverage; their native counts are not added together.

## Actual observations in the released run

| Observation | Actual result |
| --- | ---: |
| Byte-identical compact native executables | 4 |
| Native successor rebuilds after the seed | 3 |
| Normally returning ordinary subject calls | 204 |
| Original copy-provider admitted calls | 144 |
| Native compiler-entry calls | 24 |
| Complete root / guard bytes compared | 14,444 / 31,232 |
| Saved-root replay | PASS; zero added native calls |
| Paired complete emitted-frame observations | 15 |
| Accepted ordinary native graphs | 15 |
| Source refusals | 61 |
| Capacity cases / refusals | 22 / 11 |
| Static native metadata refusals | 6 |
| Compiler defect controls | 7 |
| Byte-identical predecessor object fixtures | 8 |
| Preserved previous toolchain locks | 17 |

The 144 provider calls are derived from admitted original-provider cases; this provider has no instrumented import counter. The 24 compiler-entry calls comprise twelve baseline dirty-workspace transitions and twelve transitions through the mode-reset control. These calls are distinct from the 204 ordinary subjects and from native compiler process invocations.

The seven compiler controls consist of two admission defects, four static emitted-layout defects and one observed dirty-mode defect. The admission and layout controls' emitted subject objects were not executed. All metadata/relocation controls were also static inputs to the unchanged native gate. Altered-subject executions, actual privileged executions and guest executions remain zero.

The authored successor contains 140 functions, 1,869 blocks and **9,991 instructions**, with 586,996 source bytes. The existing compiler ceiling remains 10,000 instructions, and both old and new payload ceilings remain 8,192. Private compact scratch is 80 bytes, with the result at offset 64; each public result occupies 16 bytes. The compact layout is not active in predecessor payload modes or in the compiler's own source. The old disjoint self-rebuild still produced SHA-256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.

The original copy provider was compiled by the unchanged released producer and retained whole. Its object SHA-256 is `c8cb5a2bb3c823e1a65b77d36783e4b7ab51963ae6a2a32a3e5585bbcb571e47`. The qualifier reread original objects, complete linked and loaded text, source inputs, recorded tools and producer outputs.

## Retained log and artifact

The complete released log contains **529,715 UTF-8 bytes**, SHA-256 `afba9838cb7c0f5820d2501200b74f27d312241c4c0592fe75b4c3fb08c29ce8`, including its original leading byte-order mark. All complete single-line JSON observations, the exact PASS and validator receipts, run/job/artifact API metadata, complete historical candidate log, exact lock and 53-entry comparison are retained here.

Artifact [16748481299](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49274113424/artifacts/16748481299) contains **25,447,039 bytes**, digest `sha256:eb5e3680a640042de8277db3b86796876d98b3325d1da56142d1cef9f8f50b67`; its recorded expiry is 2026-12-21T11:47:34Z. The collector downloaded and independently hashed that ZIP, then read its compact report and generated lock in memory. No executable from the archive was run.

The retained artifact-report.json is the exact **559,176-byte** member `compact-compiler/report.json`, SHA-256 `d34d37231e01dd71c1750054d8a45255b568700df244cd7a470c11a74e014547`, matching the logged strict-validator receipt. Its embedded source map equals the two logged maps. The archive is not duplicated in Git; artifact-readback.json records its verified identity and selected member identities. manifest.json records every evidence file's byte count and SHA-256.

## Consumer and main-branch scope

This result qualifies the released compact compiler and its frozen lock. The per-frame reductions still require each consumer's exact emitted call graph and complete fixed-stack proof. This result grants no ext2-import runtime, physical-root, boot/callback-stack, privileged-terminal or guest qualification. Consumer runtime qualification remains false here, and full Linux acceptance remains HOLD.

main-overlay.json is a read-only file inventory against main `3322e1658d95ce4ba53b291298b7e5a349095d04`. Its 49 existing compiler inputs are byte-identical to the released tree; four compact source files are absent. The complete promotion package adds those four files, the measured lock, the profile document and its workflow. The released candidate workflow still needs a main-branch frozen-lock guard and an own-ref concurrency group before promotion; these workflow changes are outside the frozen 53-input closure. No existing main workflow, gate, stack policy or runtime is replaced by this evidence.

This collection executes no new native code, changes no compiler source, lock or workflow, and moves no repository ref.
