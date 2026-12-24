# Complete original kstrtoull host JSONL archive

This supplement completes the two raw JSONL transfers marked pending in the ordinary native qualification at commit `c40c11ca672d0b6853b082c690f76a97380c3a96`. The original 50,808-call host campaign and saved verification are unchanged. No project test or native call was rerun.

The single archive job `1a2a610b660-d253-17b1b` exited 0 with complete 311-byte stdout and empty stderr. It streamed both original files through XZ preset 6 / CRC64, then read their complete decompression and required matching byte counts, SHA256, newline counts and final-newline status. Original file mode and immutable version remained unchanged before and after archiving, and again after transfer.

| Original | Original bytes | Observed newline count | XZ bytes |
| --- | ---: | ---: | ---: |
| journal.jsonl | 9,574,136 | 101,616 | 149,336 |
| observations.jsonl | 62,918,752 | 50,808 | 692,320 |
| Total | 72,492,888 | 152,424 | 841,656 |

The newline counts are opaque byte measurements, not a new semantic execution. Source JSONL was never parsed or reserialized. Full original SHA256 values and versions are in [report.json](report.json) and [manifest.json](manifest.json).

Both compressed files are actual Git objects. All 14 fixed-version H pages were completely read, independently checked, and reconstructed from fully read-back text Git page capsules: [journal-page-receipts.json](journal-page-receipts.json) and [observations-page-receipts.json](observations-page-receipts.json). The connector rejects binary Git reads as non-UTF-8; direct binary Git readback is not claimed. The complete page capsules preserve every compressed byte and match each actual binary-create SHA. Original filesystem mode 0600 is recorded separately from the repository artifact mode.

[original-command-records.json](original-command-records.json) preserves the original issued/start response, authoritative terminal state, complete stdout/stderr, all 13 durable job files, report bytes, binary create responses and 19 reader checks. The original driver and exact request are retained unchanged. This archive job has a retained original start response; the earlier saved-verification start-response gap remains as originally documented.

This closes only the two original host JSONL files. Auxiliary compiler, gate and decoder archival transfer remains outside this supplement. No compiler, decoder, gate, subject load, guest or privileged action occurred in this archival phase. Full Linux acceptance remains HOLD; default-runtime and guest integration do not gain qualification from an archive.
