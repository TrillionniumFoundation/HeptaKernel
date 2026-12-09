# Existing common-entry unified-router guest regression

This is the unchanged existing guest scenario rerun after native iovec providers were added to the common HIA bundle. Both PC and Q35 boards, existing positive histories and their original controls are preserved. This group does not substitute for the new readv/writev guest scenario.

The make target completed with exit zero and 8 observed guest runs. All 242 frozen inputs were checked against the isolated source again. Complete original evidence is preserved; every archive member was read back and hashed.

| Case | Board | Observed result |
| --- | --- | --- |
| ok | pc | PASS |
| ok | q35 | PASS |
| router-truncate-u64 | pc | DETECTED |
| router-truncate-u64 | q35 | DETECTED |
| stage-out-half | pc | DETECTED |
| stage-out-half | q35 | DETECTED |
| private-reply-probe | pc | REFUSED |
| private-reply-probe | q35 | REFUSED |

The raw archive contains all original logs, objects, boot images, register captures, staging records, private workspaces, frozen source copies, native compiler and source-derivation receipts, and the exact invocation. The full report and observations are retained inside the archive and in summary.json. artifact-index.json records every original member size and SHA-256.

Archive SHA-256: 9870c20c2bd93e078914c8f3cb6edcf22af72badd89165d2247ef44602af99ad. Full Linux acceptance remains **HOLD**.
