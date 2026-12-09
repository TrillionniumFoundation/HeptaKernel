# Existing common-entry close-range guest regression

This is the unchanged existing guest scenario rerun after native iovec providers were added to the common HIA bundle. Both PC and Q35 boards, existing positive histories and their original controls are preserved. This group does not substitute for the new readv/writev guest scenario.

The make target completed with exit zero and 4 observed guest runs. All 245 frozen inputs were checked against the isolated source again. Complete original evidence is preserved; every archive member was read back and hashed.

| Case | Board | Observed result |
| --- | --- | --- |
| ok | pc | PASS |
| ok | q35 | PASS |
| wrong-range-result | pc | DETECTED |
| wrong-range-result | q35 | DETECTED |

The raw archive contains all original logs, objects, boot images, register captures, staging records, private workspaces, frozen source copies, native compiler and source-derivation receipts, and the exact invocation. The full report and observations are retained inside the archive and in summary.json. artifact-index.json records every original member size and SHA-256.

Archive SHA-256: 61c66434141edc10f6b8610fc4eb6955a7a6e3180b054906e63e7deba1149262. Full Linux acceptance remains **HOLD**.
