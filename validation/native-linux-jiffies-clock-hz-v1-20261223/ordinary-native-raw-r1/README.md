# Clock ordinary native original JSONL archive

The complete original byte streams from the published Clock ordinary native
campaign are now preserved in compressed form. This is pure byte-archive and
transport evidence, with no new project import, test, compiler, decoder,
library load, native call or guest execution.

The native BUILD/HOST/SAVED qualification remains the separately published
fd2de5a17dd52d78a6b56e20f1e6cd4a964b8082 evidence. This archive adds no new machine
credit. The original host returned 431,136 calls and its original saved stage
rechecked the same count.

## Original files and lossless compression

| Original | Bytes | Newline rows | Original SHA-256 |
|---|---:|---:|---|
| journal.jsonl | 128,371,568 | 862,272 | 7e3eec5a530d3c82f02bbab863ea86010329d941b94cd83ef2f80b0f40ad484c |
| observations.jsonl | 285,006,680 | 431,136 | 63ce2c168809b219a37fde5d19f9f9aa182252497c2d6072bee6128a4a2d6b8c |

Root started one archive-only job, 1a2a589f169-d253-17071. Its authoritative
result is exit 0, complete stdout 318 bytes and empty stderr, with durable
publication and no truncation. The original report records complete streaming
reads, gzip compression, full decompression and equality of byte counts,
SHA-256, newline counts and final-newline flags. Both original file identities
and versions remained unchanged. The collector only read these existing
results; it did not rerun the compressor or decompressor.

## Actual Git transport

journal.jsonl.gz is one actual Git blob:
2c58dd8ac5cc5e90810c281cccffe4849ed2efd3, 2,639,398 bytes, SHA-256
fe18777cc2bbdf851a9847aee829d1eb78505454cad1cd40bfe7029b5c90365c.

The original observations gzip is 17,710,139 bytes, SHA-256
d3158b364db6641ae5f7263227b9335aa7a67ea24eaf11919b75d9eed3d0a696.
Its single Base64 create request exceeded the connector's 16 MiB request-body
limit. That original failure is preserved. Root approved a byte-preserving
two-part transport of the same gzip, with no recompression:

| File | Offset in original gzip | Bytes | Actual Git blob |
|---|---:|---:|---|
| observations.jsonl.gz.part-01 | 0 | 9,000,000 | f815b91a4c10ebe8d3b96356145d072006d78fed |
| observations.jsonl.gz.part-02 | 9,000,000 | 8,710,139 | d2ae35e2c17e8c0b3ae9631bb36e8c1fe38363bd |

Concatenate these two files in table order to recover observations.jsonl.gz,
then decompress the recovered gzip normally. Each part has its full SHA-256
in manifest.json. The collector compared all 17,710,139 recombined bytes and
verified the original complete SHA-256 and computed Git identity.

The whole gzip's computed Git identity is
9a3b0da390f89c915854e6e6ad6f6399d8eae166. **No successful creation of that whole
blob is claimed.** The two part identities above are actual created objects.
This distinction is explicit in the manifest and original failure response.

## Complete original receipts

All 312 compressed-file pages were read at fixed versions in chunks no larger
than 65,535 bytes. Each original response, offset, size and chunk SHA is
retained in the nine files under read-receipts/. Their complete UTF-8 Git
contents were fetched and compared byte-for-byte. Original 13 durable job
files, exact issued request, root start, authoritative terminal and full
streams are retained separately.

The Git connector rejected a direct non-UTF-8 binary readback probe; its original
response is retained. We therefore distinguish actual binary creation plus
complete original-byte receipts from unsupported direct binary Git readback.
Two readonly SSH session refusals were preserved and reconciled against the
same file identities. They did not alter or rerun the archive job.

All 18 pinned files (two raw originals, two compressed files, the report and
13 durable job files) retained their complete byte hashes, modes and versions.
The original files remain mode 0600 where recorded; regular Git evidence paths
use repository file modes and do not claim to reproduce POSIX metadata.

Earlier pending-archive wording remains historical in the original native
stage documents. This new evidence completes transport of the original raw
byte streams without modifying those records. Full Linux acceptance remains
HOLD; no syscall, default runtime, privilege or guest scope is added.
