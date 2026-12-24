# Bitmap range HOST data: complete gzip archive and independent mathematical check

Both authorized follow-up jobs completed successfully. They consume the existing HOST records; they add no native calls, library loads, project imports or source tests.

## Complete archive

| Original file | Original bytes | Original rows | Gzip bytes | Actual Git parts |
| --- | ---: | ---: | ---: | ---: |
| journal.jsonl | 32,004,320 | 260,800 | 768,132 | 2 |
| observations.jsonl | 170,999,272 | 130,400 | 3,995,725 | 9 |
| Total | 203,003,592 | 391,200 | 4,763,857 | 11 |

The archive job `1a2a9d377ec-d253-20242` exited 0 with complete 323-byte stdout and empty stderr. Its report verifies complete original reads and lossless gzip decompression, including whole SHA256 and row counts. The collector separately read all 73 fixed-version compressed pages, recomputed the two whole compressed identities, checked fresh source/archive metadata, and retained actual base64 Git-create ACKs for every part.

Parts are ordered by the numeric suffix and contain unmodified consecutive byte ranges. Concatenate each file's parts without a separator before standard gzip decompression. Every part's offset, size and SHA256 are in the archive manifest. The whole gzip Git hashes and original JSONL Git hashes are computed identities; no whole binary or original uncompressed Git blob is claimed. The 11 listed part blobs are actual materialized Git objects. No binary UTF-8 Git GET was attempted.

## Independent whole-record mathematics

The separately authorized job `1a2a9e56787-d253-20470` exited 0 with complete 240-byte stdout and empty stderr. It read all 130,400 observations and their 260,800 paired journal events. The independent whole-bitmap integer interval mask checks low32 start/count, refusal order, complete mutable root and both guards. It compared 25,116,632 bytes per root state and 50,233,264 bytes across before and after states. All eight alignment passes preserve identical argument digests and per-export counts.

The four original exports each account for 32,600 records, or 4,075 per alignment. All original categories account for the complete corpus. The exact 6,519-byte mathematical report is safe original JSON and has been created and fully read back as Git `f7b981c9c7b18bbf21a8fdedc762b8086cb1b5a7`. Its original file mode is retained in the evidence index; publication uses a normal repository file mode.

The archive report contains private operational paths. Its public file is explicitly labelled as a projection: only one fixed path prefix is substituted; every other original byte and numeric lexeme is retained. The full original report and reversible substitution are privately preserved.

## Original process evidence and limits

Each job's original start, request, authoritative result, complete stdout/stderr, exit witness, child/owner/launch records, runner and stdin are preserved. There are 26 durable files totaling 121,823 bytes. Including both original issued records and both reports gives 30 original small files totaling 208,977 bytes. Separate process bindings contain 25 checks each; 17 additional checks bind the two reports to each other and to the complete compressed archive.

All original operational captures remain private. The public opaque index records 16 exact capsule identities; the complete private index supplies their original locations to root. The collector did not repeat the 203 MB uncompressed transfer or run a second decompressor.

One evidence-capsule write returned an SSH deadline error. Its old UNKNOWN outcome and subsequent exact-path FileNotFound responses remain preserved. Root authorized one create-only retry using the same path and identical complete bytes; it succeeded and was fully read back. That new ACK is explicitly a new materialization, not a recovered historical ACK. Two reader-only representation mistakes are also recorded without changing either producer result.

Existing source/native qualification boundaries and earlier provenance gaps remain unchanged. Full Linux acceptance remains HOLD; default-runtime integration and syscall completeness remain false. Root alone publishes this evidence.
