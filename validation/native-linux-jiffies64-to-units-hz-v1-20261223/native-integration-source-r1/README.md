# Supplied-HZ jiffies64 shared integration: R4 source qualification

**169 / 169 pure source controls passed.** This directory is a lightweight publication of the original R4 preparation and source results, with the earlier R2/R3 failures retained.

- Preparation job: `1a2a4a937d1-d253-15bf7`, exit 0, complete outer streams 290 / 0 bytes.
- Source job: `1a2a4aa617a-d253-15c22`, exit 0, complete outer streams 623 / 0 bytes.
- Inner source streams: 61 / 29,264 bytes; all 169 tests passed in 88.551 seconds.
- Source inventory: all 260 files read; all source bytes and modes unchanged; 37 declared project modules.
- New compiler, decoder, gate, subject load, native call, guest and privileged execution counts: all zero.

The complete original JSON strings and streams are retained without reserializing their raw integer values. [source-report.json](source-report.json) is the outer audit result; [controls-report.json](controls-report.json) is the inner producer result. [source-command-records.json](source-command-records.json) contains the exact root-owned start, authority and complete streams. [independent-peer.json](independent-peer.json) states the separate reader's verified scope.

The 216,976 units records are synthetic model observations. The 140,608,808-byte raw units JSONL remains at its original R4 path with SHA-256 `37164e3babf975adea4d8dbe2d2ac8a8b56822bab5566b3d0600036e954f62a3`. Complete raw archival transport remains pending; see [raw-evidence-status.json](raw-evidence-status.json). No native or CI qualification is claimed by these source results.

## Preserved history

[R2 preparation failure](r2-preparation-failure-report.json) occurred before test execution. [R3 outer failure](r3-source-failure-report.json) remains FAIL despite the separate inner 169 OK result. R3 omitted the final report write, which the unchanged outer auditor correctly required. R4 adds back that exact parent write and its inverse literal. No original report or prior job was modified or rerun.

The pinned preparation-time guide remains Git `0e56efd8698beb3240a8065bc32c45a09eee0e73`. The separate [qualification document](../../../docs/native-linux-jiffies64-to-units-hz-native-integration-qualification.md) records the actual R4 outcome. Native build/run/replay acceptance is pending the new integration's actual ordinary CI artifacts.
