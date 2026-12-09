# Existing common-entry dupfd-query guest regression

This is the unchanged existing guest scenario rerun after native iovec providers were added to the common HIA bundle. Both PC and Q35 boards, existing positive histories and their original controls are preserved. This group does not substitute for the new readv/writev guest scenario.

The make target completed with exit zero and 4 observed guest runs. All 247 frozen inputs were checked against the isolated source again. Complete original evidence is preserved; every archive member was read back and hashed.

| Case | Board | Observed result |
| --- | --- | --- |
| ok | pc | PASS |
| ok | q35 | PASS |
| inode-identity | pc | DETECTED |
| inode-identity | q35 | DETECTED |

The raw archive contains all original logs, objects, boot images, register captures, staging records, private workspaces, frozen source copies, native compiler and source-derivation receipts, and the exact invocation. The full report and observations are retained inside the archive and in summary.json. artifact-index.json records every original member size and SHA-256.

Archive SHA-256: 447153a21e79b3d560e67e3e533fcf16a6f07541f23a5b99e21b266424febaf2. Full Linux acceptance remains **HOLD**.
