# Complete original kstrto32 SOURCE22 JSONL archive

This supplement completes transfer of the three large original source-observation files from the SOURCE22 qualification published at commit `066862365f9f613641eb7b148e5e930db6260ee6`. The original source job `1a2a5f64811-d253-17922` and its 22 test results are unchanged. No model, typed interpreter, source test or machine stage was rerun.

The single archive job `1a2a610d484-d253-17b1e` exited 0 with complete 297-byte stdout and empty stderr. It streamed the original bytes through XZ preset 6 / CRC64, then read each complete decompression and required matching byte counts, SHA256, newline counts and final-newline status. Original modes and fixed versions remained unchanged before and after archiving, and again after transfer.

| Original | Original bytes | Observed newline count | XZ bytes |
| --- | ---: | ---: | ---: |
| corpus.jsonl | 65,738,185 | 18,670 | 353,960 |
| goldens.jsonl | 2,474,328 | 880 | 29,116 |
| properties.jsonl | 32,209,507 | 9,997 | 232,708 |
| Total | 100,422,020 | 29,547 | 615,784 |

These are opaque byte and newline measurements, not new semantic observations. The archive preserves all original JSON/JSONL bytes, including raw integers. No JSONL content was parsed or reserialized. Full original SHA256 values and versions are in [report.json](report.json) and [manifest.json](manifest.json).

All three compressed files are actual Git objects. The 11 complete fixed-version H pages were checked and then reconstructed from their fully read-back text Git capsules: [corpus-page-receipts.json](corpus-page-receipts.json), [goldens-page-receipts.json](goldens-page-receipts.json), and [properties-page-receipts.json](properties-page-receipts.json). Each full reconstructed byte sequence matches its actual binary-create SHA. Direct binary Git readback is not claimed because the connector rejects binary content as non-UTF-8. Original mode 0600 is recorded separately from repository artifact mode.

[original-command-records.json](original-command-records.json) retains the exact issued/start response, authoritative terminal state, complete stdout/stderr, all 13 durable job files, original report bytes, binary create responses and 23 reader checks. The original archive driver and exact request are unchanged.

The previously published `mutants.jsonl` and `parser-refusals.jsonl` files remain in the parent source evidence directory and were not duplicated or rerun. This archival supplement adds no native, guest, privileged or default-runtime qualification. Full Linux acceptance remains HOLD.
