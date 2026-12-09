# Existing common-entry legacy-open guest regression

This is the unchanged existing guest scenario rerun after native iovec providers were added to the common HIA bundle. Both PC and Q35 boards, existing positive histories and their original controls are preserved. This group does not substitute for the new readv/writev guest scenario.

The make target completed with exit zero and 2 observed guest runs. All 243 frozen inputs were checked against the isolated source again. Complete original evidence is preserved; every archive member was read back and hashed.

| Case | Board | Observed result |
| --- | --- | --- |
| production | pc | PASS |
| production | q35 | PASS |

The raw archive contains all original logs, objects, boot images, register captures, staging records, private workspaces, frozen source copies, native compiler and source-derivation receipts, and the exact invocation. The full report and observations are retained inside the archive and in summary.json. artifact-index.json records every original member size and SHA-256.

Archive SHA-256: 60e05f5ee4bbf5f59c14eb23293c461063c9bfadd00e656389800bc6758ef8c3. Full Linux acceptance remains **HOLD**.
