# Reciprocal-scale SOURCE20: complete three-stream lossless archive

The single authorized archive job `1a2a86a3831-d253-1d289` completed with exit 0 and complete stdout/stderr of 304/0 bytes. It archived the three previously pending original SOURCE20 streams. All 16,206,430 original bytes and 54,721 newline-delimited rows were read, compressed with XZ/CRC64, and fully decompressed by the archive driver. Original and recovered byte counts, SHA256, newline counts, and final newline flags matched exactly. Original sizes, modes, and immutable-read versions stayed unchanged.

| Original stream | Original bytes | Original rows | XZ bytes | Actual binary Git |
|---|---:|---:|---:|---|
| call-events.jsonl | 6,337,616 | 36,522 | 308,240 | 64014548aa072ef984cf84e4b292558f672a1f0e |
| corpus.jsonl | 4,623,336 | 8,097 | 242,084 | 9515af55fd8dfb157720eff37a772d672d58e740 |
| properties.jsonl | 5,245,478 | 10,102 | 128,896 | 025564d356e9b1d5a83e4245ff04b78c643ceeb4 |

The collector read all 679,220 compressed bytes in 11 fixed-version pages, checked each page and every complete file, and preserved all three actual base64 Git-create responses. Each archive fits within the 491,520-byte publication-part bound and is therefore one complete binary blob. Binary Git objects were not fetched through a UTF-8 text API. The public transfer proofs retain the intentional XZ base64 payloads and clearly projected H request paths.

One read at offset 196,608 of call-events.jsonl.xz timed out. Its original error is retained privately and in the labelled transfer projection. Only the two missing pages were read afterward with the same immutable version; the three successful pages and archive producer were not repeated.

All 13 durable files (50,344 bytes), the original issued request, report, complete streams, source-file metadata, original XZ pages, and create responses are preserved in private H capsules. Public report/tool-record artifacts are explicitly labelled path projections. Their byte identities are separate from the computed identities of the originals. No raw operational request or private-path capsule was created as a Git object.

This archive closes transfer of the three pending large SOURCE20 streams. It preserves their existing execution result and adds no source, model, native, guest, or whole-kernel qualification. The original small goldens/mutants/parser streams and original SOURCE20 records remain unchanged. This collector started no process and wrote no main branch.
