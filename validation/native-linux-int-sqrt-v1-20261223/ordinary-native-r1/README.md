# Integer square root: completed ordinary native qualification

The frozen private HIA scalar implementation passed preparation, machine-code build, 15,362 ordinary-host calls, and an independent saved-result check. Both HOST streams are now archived in full as lossless XZ files. The implementation exposes `native_linux_int_sqrt32_v1` and `native_linux_int_sqrt64_v1`; each received 7,681 calls.

[Root review](root-final-review.json), [publication row map](root-row-map.json), and [complete HOST archive](host-raw-xz-r1/manifest.json) bind the current evidence. This increment publishes evidence for the already qualified private tuple and preserves the current shared helper.

## Actual phase results

| Phase | Actual result | Evidence |
| --- | --- | --- |
| PREP | Exit 0; 108 staged source inputs, 52 Python AST checks and nine qualified tools from a 162-entry available pool | [Public report projection](preparation/report.json) and [root review projection](preparation/root-review.json) |
| BUILD | Exit 0; two byte-identical subject compilations, one ordinary admission-gate call, one decoder and two exports; zero subject loads or calls | [Build report projection](build-originals-r1/original-build-report.json), [28-artifact index](build-originals-r1/artifact-index.json) and [root review projection](build/root-review.json) |
| HOST | Exit 0; one sealed library load and 15,362 native calls, split equally between the two exports | [Public report projection](host/report.json) and [root review projection](host/root-review.json) |
| SAVED | Exit 0; all 15,362 observations and 30,724 journal events checked, with zero new native calls, library loads, compilations or decoders | [Public report projection](saved/report.json) and [root review projection](saved/root-review.json) |

The root independently reconstructed all 28 BUILD artifacts: 710,278 original bytes across 36 fixed-version pages. Four complete ELF objects were parsed. The 2,212-byte subject text, all 672 ABI metadata bytes including padding, both linked export addresses and all 358 decoder rows were checked. The 150,807-byte gate text matched its qualified identity. The required stack bound was 7,696 bytes within the fixed 65,536-byte allocation.

The calls use scalar values at offset zero. Their buffer-root span and compared guard bytes are both zero. These are scalar-call measurements, not buffer or guest-kernel measurements.

## Complete HOST streams

| Original stream | Original bytes | Original rows | Published lossless XZ bytes |
| --- | ---: | ---: | ---: |
| Journal | 3,786,642 | 30,724 | 48,756 |
| Observations | 2,492,413 | 15,362 | 79,876 |
| Total | 6,279,055 | 46,086 | 128,632 |

[Journal archive](host-raw-xz-r1/journal.jsonl.xz) and [observation archive](host-raw-xz-r1/observations.jsonl.xz) preserve the complete scalar records. The archival process checked full decompression against each original byte count, SHA-256 and row count and confirmed unchanged source metadata. Root then received every compressed byte in three fixed-version pages and bound the actual binary Git creates. The [manifest](host-raw-xz-r1/manifest.json) records original and compressed identities separately.

The older phase documents retain the pending-transfer statements that were true when they were written. This top-level review records the completed transfer. No uncompressed raw Git-object creation is claimed.

## Public evidence and exact private originals

The [original-to-public map](privacy/original-to-public-map.json) identifies every original and public representation separately. Of 95 evidence rows, 22 retain safe original bytes; 73 contain explicitly labelled projections. Original operational requests, start responses, process records and read-page capsules are retained privately. Public request files are identity-only and are not executable requests. The projected JSON preserves numeric primitive spellings; it does not round original wide integers through a JavaScript numeric conversion.

The [private retention index](privacy/private-retention-index.json) describes 91 distinct original contents totaling 10,652,722 bytes, including the four additional HOST archive records. Root independently rechecked the complete server-side SHA-256 and 0600 mode of ten private storage files. A second whole-container download is not claimed. [Projection rules](privacy/projection-rules.json), [scan results](privacy/publication-scan.json) and complete public-object creation/readback receipts accompany the map.

Names such as `original-records.json` in this evidence directory are historical locators. Their current public contents explicitly declare whether they are projections; the map is authoritative for the distinction.

## Remaining evidence and integration boundaries

The full original BUILD-start tool response was lost before this publication. The original durable process records, complete output and artifacts were independently checked. The [recovered binding](build/recovered-process-binding.json) is explicitly a reconstruction and does not replace the missing original response. The outcome of the old issued-blob create also remains unknown.

The PREP producer's `unused_pool_paths_not_read` label covered 54 paths outside the copied native source closure. One of those was read separately for qualification, leaving 53 actually unread pool paths. The original report is preserved and the root review records that correction.

This private implementation retains its qualified 2,252-byte observer function from its explicit historical donor. The current shared helper has a different 2,898-byte observer. This qualification does not install the historical private helper or claim those functions are equal.

No guest execution or default-runtime integration is added. All 659 source-family, 422 syscall-table and 17 whole-system gate statuses remain unchanged; `inventory_complete` and `full_rewrite_complete` remain false.
