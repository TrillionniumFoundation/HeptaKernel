# Existing common-entry status-flags guest regression

This is the unchanged existing guest scenario rerun after native iovec providers were added to the common HIA bundle. Both PC and Q35 boards, existing positive histories and their original controls are preserved. This group does not substitute for the new readv/writev guest scenario.

The make target completed with exit zero and 10 observed guest runs. All 246 frozen inputs were checked against the isolated source again. Complete original evidence is preserved; every archive member was read back and hashed.

| Case | Board | Observed result |
| --- | --- | --- |
| ok | pc | PASS |
| ok | q35 | PASS |
| router-truncate-u64 | pc | DETECTED |
| router-truncate-u64 | q35 | DETECTED |
| stage-out-half | pc | DETECTED |
| stage-out-half | q35 | DETECTED |
| skip-flag-publication | pc | DETECTED |
| skip-flag-publication | q35 | DETECTED |
| private-reply-probe | pc | REFUSED |
| private-reply-probe | q35 | REFUSED |

The raw archive contains all original logs, objects, boot images, register captures, staging records, private workspaces, frozen source copies, native compiler and source-derivation receipts, and the exact invocation. The full report and observations are retained inside the archive and in summary.json. artifact-index.json records every original member size and SHA-256.

Archive SHA-256: d28b61179e7c0b3680f9ae3e7d39f037ac7541405a4664929b071d0010a07a0f. Full Linux acceptance remains **HOLD**.
