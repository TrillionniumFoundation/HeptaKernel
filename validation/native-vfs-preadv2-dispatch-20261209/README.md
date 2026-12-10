# Native preadv2/pwritev2 common entry: complete execution originals

**PASS for the bounded stable-page RAM-file contract. Full Linux acceptance remains HOLD.**

This evidence covers the completed `native-linux-vfs-preadv2-host-r1` campaign:
the common native HIA entry contains **22 objects, 51 ABI records and 35
relocations**, admitted by the separately locked **24-object gate**. Its exact
request/state sizes are **224 / 9024** bytes; accepted arena sizes are
**4192, 33264, 33272 and 33288**. Later gate revisions require their own
qualification. The frozen campaign inputs remain available even when the
working checkout advances.

The original `campaign/report.json` is **22,804,187 bytes**, SHA-256
`ab2623f6382f85438e293cf1a567f0a79f2601b017ed96c58924fd57c594bd94`.
All **102 frozen source inputs** were reread unchanged when the test finished
and were independently checked again while archiving their captured copies.
The final loaded native text matched the admitted and linked original text.
The campaign contributes **zero guest executions**.

## Completed observations

| Campaign section | Completed calls |
| --- | ---: |
| New common-entry RWF vectors: directed, all 512 low flag combinations, random and execution-pin cases | 6,808 |
| Original positional vectors, both supported arena sizes and raw syscall high words | 2,384 |
| Original sequential vectors, three supported arena sizes and raw syscall high words | 2,670 |
| Original scalar routes across all four arena sizes | 16,864 |
| Exact root shapes, malformed graph/pin and unsupported syscall cases | 264 |
| Same-address, dirty-arena, shared-graph mixed lifecycle | 38 |
| Actual Linux raw-syscall comparisons through the common entry | 2,622 |
| **Complete primary call records** | **31,650** |
| Separate page-protection subprocesses | **52** |
| Separately compiled implementation controls, each detected after normal return | **17** |

The 2,622 Linux comparisons are included in the 31,650 primary records. The
52 protected calls and 17 compiled controls have their own complete original
fixtures, reports and process/control recordings.

Every primary call retains the complete request, arena and canonical state
before and after the native call, plus the full 64-bit result. The comparison
checks all root bytes, explicit/current-position cursor semantics, alias
behavior, stored OFD flags, per-call R9 low-32 flags, full R10 offsets, error
priority and preservation of the added scratch tail on every older route.
The mixed campaign reuses the same three backing addresses across old and new
syscalls and closes all descriptors.

The visible object/vector model is independent Python. Complete private
scratch expectations use Python orchestration of separately Core-compiled
providers; those providers reuse the original owner/iovec/RAM algorithms.
The real Linux transport uses a raw `syscall` instruction and compares the
whole resulting file, entire user page, original and alias cursor, and OFD
flags. The actual reference host was **Linux 6.18.64**, identified in the
original report. Execution of the pinned Linux 7.3.4 source kernel is not
claimed by this campaign.

The compiled controls remove either new route, incorrectly zero-extend an
errno, damage old-vector scratch tails, use the wrong offset/flag register,
truncate R10, reject the current-position sentinel, or omit guard/flag/gather/
owner-validation/user-publication work. Their objects replace production
objects, keeping the same 22-object count.

## Retained containers

All **1,277 original campaign files** are recoverable with their exact bytes
and Unix modes. Eight exact tool executables and the launch log/invocation
record bring the total to **1,287 retained files**, containing
**183,866,534 original file bytes**. Tar container timestamps are normalized;
the original file contents and modes are preserved.

| Stored file | Bytes | SHA-256 |
| --- | ---: | --- |
| `report-original.tar.xz` | 1,627,064 | `2b60b031f99be5d6c7cc07df08cfc73a52d822cdef884e21de3cb5a4dec4f608` |
| `campaign-originals.tar.xz.part-000` | 4,194,304 | `b28fd49e5802763ac85b0c8e19ef9fdc88b802ea2e6d461205ebcf0f58d38602` |
| `campaign-originals.tar.xz.part-001` | 4,194,304 | `9827a63c97b29ec53797463fb359dde9abd42b1cb8a152a08389fd833fae74c0` |
| `campaign-originals.tar.xz.part-002` | 2,213,516 | `c137af6a97ab39df0e71c44d46693d55508c23eb52d1140714843f90a6f57f06` |
| `native-call-records.bin.xz` | 1,759,576 | `b0889862efef263cd96f12c42ec2d80142d4cef528388a55969c165bb4f01751` |

Every stored compressed file is smaller than 5 MiB. The three numbered parts
are exact consecutive byte pieces of one **10,602,124-byte**
`campaign-originals.tar.xz` container, whose SHA-256 is
`8b8d3ff6c47f8af760cedec993eb3af2c1d3c43d0fdbcf71f44bba9f0606ea25`.
The restore program validates each part and their concatenation before reading
the tar members.

`report-original.tar.xz` contains the untouched original report.
`campaign-originals.tar.xz` contains 1,285 files:

- All other campaign originals, including each frozen source, both object
  compiles, admitted bundles, link/load evidence, Core provider oracles, all
  compiled controls, expected/actual root images, Linux inputs/outputs,
  protection fixtures and subprocess output.
- The exact Core, Views, Subviews and Disjoint compiler executables, plus the
  observed linker, symbol inspector, Python executable and Linux C compiler.
  These preserve the recorded tools; a complete operating-system installation
  is outside this archive.
- The original combined launch output and an explicitly labeled invocation
  metadata record written after execution from the retained command and
  observed exit status.

`artifact-index.json` records the size, SHA-256, mode, original path and
container mapping of every original file. Every tar member was reopened,
hashed and checked against that index immediately after packing. The original
campaign files were not deleted or changed.

## Full recording and exact gzip restoration

The original main recording, `campaign/native-calls.bin.gz`, is
**44,947,181 bytes**, SHA-256
`a24153ce7a1e93550363a1da72b55fcc234312865e0190dce70747abf042af06`.
Its complete decoded recording is **2,447,111,334 bytes**, SHA-256
`bec961f9a4e9b7e4c96f6ffed110c7cac1d07fb28b669fb6b1b669ce83d7819f`.
That complete decoded stream is stored losslessly in
`native-call-records.bin.xz`.

The recording starts with `HIAPUC01`. Each following record contains the
little-endian `<QQ6Q` header: record index, complete unsigned 64-bit result,
and the six root lengths. It is followed by all three before-images and then
all three after-images. All 31,650 records were parsed again to their exact
end; the decoded-stream size and hash were verified.

The original producer used Python `gzip.GzipFile` with an empty filename,
`mtime=0`, compression level 9, and zlib **1.3.2**. The retained gzip header
is `1f8b08000000000002ff`. The packer actually reconstructed the original gzip
from the XZ-decoded stream and obtained the exact original size and SHA-256.
A separate restore process repeated reconstruction with different input chunk
boundaries and again obtained the same original gzip bytes. Thus the original
compressed container was demonstrably recovered, in addition to preserving
every decoded observation byte.

`restore-evidence.py` always checks the final gzip identity. If a different
zlib runtime produces different compressed bytes, it refuses to report a
successful original-container restoration; the complete decoded record stream
remains directly readable from XZ. The successful tested runtime and exact
recipe are recorded in `summary.json`.

## Independently verified restore

The packer invoked the separate restore script into a fresh directory and
restored **all 1,287 files**. Every restored file's full SHA-256, size and mode
matched its original entry. Each of the 1,277 campaign files was then compared
again with the still-present source campaign. The result is retained in
`restore.stdout` with SHA-256
`958d5a4ad281fd8aa2185a15ece4bbd88befcf3975960895122e4fb133dcc223`;
`restore.stderr` is empty.

From the repository root, choose an output directory that does not yet exist:

```sh
python -I -S -B \
  validation/native-vfs-preadv2-dispatch-20261209/restore-evidence.py \
  --output /tmp/heptakernel-preadv2-dispatch-restored
```

The restored report and exact original gzip appear under `campaign/`.
Restoration streams the large decoded recording while reconstructing its
gzip, so it does not create a 2.45 GB uncompressed temporary file.

The original campaign command is retained in `launch/invocation.json`.
Its bounded contract remains eight FD/OFD slots, two dense RAM inodes and a
stable 4,096-byte user page. General mappings, faultable kernel copying,
concurrent ownership, arbitrary file types, persistence, the excluded RWF
capabilities and full Linux compatibility require separate implementation and
evidence.
