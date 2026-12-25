# AndNot SOURCE20: six complete original data archives

This checkpoint retains all six original output files from the qualified AndNot SOURCE20 run. The one data-only archive job exited successfully. Root replay independently restored all compressed pages and verified complete gzip SHA256 and Git identities, CRC/ISIZE, original SHA256 and Git identities, exact lengths, newline counts and final newlines. All six complete replay results equal the collector results byte for byte.

| Original file | gzip bytes | Original bytes | LF count | Actual binary CREATEs |
|---|---:|---:|---:|---:|
| boundaries.jsonl | 106,425 | 2,491,320 | 172 | 1 |
| corpus.jsonl | 626,711 | 14,064,127 | 2042 | 2 |
| domain-refusals.jsonl | 249 | 1,955 | 22 | 1 |
| fuel-and-shift.jsonl | 184 | 1,064 | 6 | 1 |
| goldens.jsonl | 149,013 | 3,180,880 | 220 | 1 |
| parser-refusals.jsonl | 303 | 855 | 9 | 1 |
| Total | 882,885 | 19,740,201 | 2,471 | 7 |

## Read and replay

Start with [public-manifest.json](public-manifest.json), [root-result.json](root-result.json) and [root-row-map.json](root-row-map.json). The manifest maps every reader, input, complete original capture and binary part to a repository path and immutable identity. Existing dependencies retain their original paths; new data is stored here. The prior source result is retained at `validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-result.json`.

Five files are whole gzip objects. For `corpus.jsonl`, concatenate `archives/corpus.jsonl.gz.part0000` and `archives/corpus.jsonl.gz.part0001` in that order. Their ranges cover exactly 626,711 bytes; the reconstructed whole Git identity `0d92317e16b4e721ee421f2acb8dfd852a0337db` is computed, while the two part CREATE acknowledgements are actual. Whole uncompressed identities are also computed from fully verified bytes; no uncompressed Git CREATE is claimed.

For the complete original-capture replay, load the six file-index texts and their seven opaque part capsules, then call the unchanged `verifyCapturedSourceGzipFile(indexText, originalReportText, readCapsuleByIdentity, {pako,jssha,consumer,projector}, I, bindings)`. The manifest pins all implementations and their existing repository locations. Restore the report from its original before/page/after records in the critical capture. Restore each capsule using only that envelope's declared private slots, matched against the original values by exact byte length and SHA256. Never replace literal markers belonging to a different envelope. The compressed bytes remain opaque during lexical restoration. Read binary Git objects as bytes; the UTF-8 blob API is unsuitable for gzip.

The bounded consumer checks one complete gzip member, full CRC/ISIZE and exact input exhaustion. It hashes the complete output incrementally using at most 65,536-byte output chunks, records every LF and final byte, and never evaluates decompressed content or retains a complete raw buffer. Root additionally compared all twelve raw/gzip before/after original metadata strings and numeric lexemes, and bound all six recovered identities to the original SOURCE20 report metadata.

## Process and source provenance

The critical capsule preserves fresh authoritative process status, complete stdout/stderr with EOF and the original 11,236-byte report. The durable capsule preserves the exact directory, 26 file-info responses and one actual UTF-8 batch containing all 13 files, 51,796 bytes. The report and durables total 14 original files and 63,032 bytes. The existing durable reader consumes the actual files object in the fixed 13-name order; each original batch pointer is checked against its real ordinal/path/version and original response identity before adaptation. Original request and response strings remain unchanged. The original process reader binds the root-issued request, exact 1536-byte stdin, digest, nonce, exit witness, launch metadata, complete logs and resources. The physical runner mode is 0700; other durable modes are 0600.

Two collector-only assumptions were corrected from already-retained responses: the directory reply is plain text, and runner.py is 0700. The independent static peer also retains its reader-only correction concerning an optional parent identity. These diagnostics did not change an original file, source producer, archive producer or request. Candidate and peer receipts each close at one finite receipt layer.

This archive adds 334 complete capture/byte checks, 12 exact metadata-pair checks and six original-source identity bindings. It adds no source tests, HIA runs, compiler runs, native calls or guest boots. All whole-kernel, syscall and source-family obligations retain their existing status.
