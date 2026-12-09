# Existing common-entry write-user guest regression

This is the unchanged existing guest scenario rerun after native iovec providers were added to the common HIA bundle. Both PC and Q35 boards, existing positive histories and their original controls are preserved. This group does not substitute for the new readv/writev guest scenario.

The make target completed with exit zero and 6 observed guest runs. All 245 frozen inputs were checked against the isolated source again. Complete original evidence is preserved; every archive member was read back and hashed.

| Case | Board | Observed result |
| --- | --- | --- |
| ok | pc | PASS |
| ok | q35 | PASS |
| eager-user-load | pc | DETECTED |
| eager-user-load | q35 | DETECTED |
| zero-extend-errno | pc | DETECTED |
| zero-extend-errno | q35 | DETECTED |

The raw archive contains all original logs, objects, boot images, register captures, staging records, private workspaces, frozen source copies, native compiler and source-derivation receipts, and the exact invocation. The full report and observations are retained inside the archive and in summary.json. artifact-index.json records every original member size and SHA-256.

Archive SHA-256: ae0dabb9a3ec9f302e18af4f3864e1387a49a3e89515eda769f903219a14cd71. Full Linux acceptance remains **HOLD**.
