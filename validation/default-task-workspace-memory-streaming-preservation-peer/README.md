# Independent source review: RAM streaming preservation

Reviewed target: ba5d4d923c4339cb1e8431787906fedf58a743b5.

The complete preserve-streaming.py (5773 bytes) and streaming-preservation-spec.json
(4880 bytes) were read as source. This review performs no shell/Python/AST/import,
model, compiler, native, guest or ref operation.

## Result

The main payload path uses bounded reads, verifies full source/archive/part
identities and the original regular-file modes in the archive, and requires
every expected member plus the exact embedded manifest. Ordered parts must
reconstruct the complete archive length, SHA-256 and Git blob identity.

Three associations matter for R2:

| Item | Exact source finding | Required treatment |
| --- | --- | --- |
| R1 qualification versus R2 | Qualification is copied from the spec without comparison with host/command reports. The original spec hardcodes R1 time, PASS counts and readback fields. | Keep the original spec as R1 history; construct R2 qualification from its actual original reports and commands with complete identities. |
| Exposed versus archived reports | A late exposed copy is compared with its current source, not with the earlier sealed archive entry. | Require source and destination identity to equal the corresponding original manifest entry. |
| Earlier archive retention | Delivery refuses preexistence, while the archive is opened in overwrite mode. | Use and enforce a fresh attempt-specific archive path. |

Root states that R2 uses new *-r2 paths and qualification from its completed
prepare/host reports and commands. The new runner/spec is outside this reviewed
commit; this source review does not claim to have verified its execution.

## Streaming and custody

File hashes use 65536-byte chunks. Each payload is rehashed against the inventory
before and after tar insertion; its mode is checked. Complete tar readback checks
length, SHA-256, Git blob, mode and exact manifest bytes, rejects unexpected or
duplicate members, and requires the inventory to be exhausted.

Parts are at most 524288 bytes, each is independently reread, and a second
ordered concatenation is streamed through the complete-archive digests.
Complete journals are not buffered in memory. Paths, identity rows and the
manifest are metadata buffers whose size grows with the inventory.

The fixed spec has six groups, eleven explicit files and six exposed copies.
All exposed sources are already included in the archive spec. Archive and
delivery destinations lie outside every source group. Regular-file modes are
verified in the archive; exposed-copy modes, empty directories and special
filesystem objects are not part of that mode claim.

The source set must be immutable after all producer journals are closed. The
script does not re-enumerate filenames at the end. The written convenience
complete-manifest.json.gz is not decompressed and compared; its uncompressed
counterpart inside the archive is fully verified. A gzip round-trip check would
bind that additional copy to the exact same bytes.

Payloads are fully read and compared by exact length, SHA-256 and Git blob
SHA-1, rather than a simultaneous paired byte loop. The manifest itself is
compared directly by bytes. No script or ELF from the archive is executed.

## Failure scope

Caught failures retain stage, exception and traceback and re-raise. Partial
archive and parts remain, and the script deletes no original payload. Initial
setup precedes the main try; abrupt termination cannot be caught. The outer
command must retain stdout/stderr, timestamps and actual exit status. A progress
PASS alone does not establish delivery completion, because delivery.json is
written afterward.

R1's lost raw journals remain lost. A complete new R2 archive has its own identity
and cannot reconstruct or rename those missing originals.

## Files

- report.json: complete findings, exact associations and limitations.
- source-inventory.json: source identities, full original spec and locations.
- manifest.json: exact identities of the three review payloads.

Status: source review complete with R2 binding requirements. No new execution or
preservation result is claimed.
