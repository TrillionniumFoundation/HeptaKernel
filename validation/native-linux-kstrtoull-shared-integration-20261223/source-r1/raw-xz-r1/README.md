# Shared23 SOURCE232 — all fourteen original JSONL streams preserved

The original 232-control source campaign's fourteen JSONL files are preserved losslessly in this directory. They contain **1,164,899,434 original bytes and 1,765,681 lines**, stored as **21,293,140 XZ bytes** in 52 bounded binary parts. Every part has an immutable Git identity and a companion capsule containing the complete original H page responses.

The archive producer ran exactly once as `1a2a66540ee-d253-18481`. Its authoritative exit was 0, with complete stdout/stderr of 307 / 0 bytes. It streamed each original file through XZ, decompressed the entire result, and compared complete byte counts, SHA256 values, newline counts and final-newline state. All fourteen original source file versions/modes and the frozen 387-source bindings stayed unchanged. The collector did not rerun SOURCE232, a model, a VM, a compiler, a decoder, a gate, a subject library, or a guest.

## Files

| Index | Original stream | Original bytes | XZ bytes | Parts |
| --- | --- | ---: | ---: | ---: |
| 0 | clockevent-synthetic-observations.jsonl | 39,808,496 | 712,284 | 2 |
| 1 | clocksource_delta-model-observer.jsonl | 10,770,848 | 383,796 | 1 |
| 2 | cyc2ns-synthetic-observations.jsonl | 24,883,344 | 236,604 | 1 |
| 3 | jiffies-clock-synthetic-observations.jsonl | 288,888,056 | 8,930,840 | 19 |
| 4 | jiffies-word-units-synthetic-observations.jsonl | 208,751,736 | 2,082,768 | 5 |
| 5 | jiffies64-units-synthetic-observations.jsonl | 140,608,808 | 2,511,924 | 6 |
| 6 | kstrtoull-synthetic-observations.jsonl | 63,075,176 | 625,364 | 2 |
| 7 | ktime_add_safe-model-observer.jsonl | 6,404,228 | 153,528 | 1 |
| 8 | ktime_delta-model-observer.jsonl | 1,740,670 | 51,516 | 1 |
| 9 | ktime_set-model-observer.jsonl | 4,028,456 | 182,052 | 1 |
| 10 | limits-synthetic-observations.jsonl | 26,125,688 | 343,480 | 1 |
| 11 | mult-shift-synthetic-observations.jsonl | 10,804,144 | 140,856 | 1 |
| 12 | nsecs-jiffies-synthetic-observations.jsonl | 71,896,632 | 695,972 | 2 |
| 13 | units-to-jiffies-synthetic-observations.jsonl | 267,113,152 | 4,242,156 | 9 |

`manifest.json` fixes each original path, original bytes/hash/mode/version, XZ identity, part order, actual binary SHA, original-page capsule, and complete transfer receipt. Reassembling a file means concatenating only its numbered `.part-000`, `.part-001`, … binary files in the manifest order. The result has the complete XZ identity shown in the manifest. Decompressing it recovers the original JSONL bytes exactly. JSON values were never parsed or reserialized by the archiver or collector.

The producer used `FORMAT_XZ`, `CHECK_CRC64` and preset 6. Source and archive files had mode 0600; their actual mode is retained in the original metadata and manifest. The publication uses ordinary Git mode 100644 for the stored parts and evidence documents.

## Complete readback and original process evidence

The 353 version-pinned original H pages were retained in 52 text capsules. Each text capsule was created in Git, read back completely, and decoded to recover the corresponding binary bytes. Full lengths, SHA256 values and Git object identities were checked. Multi-part files carry a computed whole-file Git identity; no nonexistent whole binary Git object is claimed. Single-part files may also use their actual binary blob as the whole-file identity.

The Git text-blob reader does not support binary UTF-8 decoding. Its original refusal is preserved in the first transfer receipt. The accepted readback chain is the actual binary create plus a complete Git read of the original-page capsule and exact reconstruction of those binary bytes; this publication does not claim that a binary text-fetch succeeded.

`archive-report.json`, `command-records.json`, `original-durable-pages.json` and `original-report-pages.json` preserve the producer's original report, request/start/terminal, full logs, all thirteen durable files and original file reads. The frozen driver, exact request, complete parent inverse and input manifest are included separately. The raw-data scope remains the original SOURCE232 cohort.

## Collector reset retained as a diagnostic

The final file's nine binary parts and nine original-page capsules had all returned actual Git identities and completed capsule readback before the collector's final summary call encountered an h2 BrokenPipe and a runtime replacement. The outcome of that unreturned completion-receipt/group creation remains **UNKNOWN**. It was not blindly reissued.

A distinct reconciliation receipt reconstructs all nine parts from the already saved capsules, checks all seventy original pages, and binds a fresh unchanged file version/mode/hash. The original nested Git-create response bodies for these nine parts/capsules were held in the lost runtime store and are not reconstructed or claimed as retained. Their returned actual SHAs, complete original H pages and reverified bytes remain preserved. No producer or archive operation was repeated.

All fourteen SOURCE232 content files are closed by this index. The separate launcher14 data (42,787,147 bytes) and later Boolean adapter SOURCE17 data (480,540,709 bytes) are outside this archive and retain their own pending transfer status. This archival result changes no execution qualification or shared production code.
