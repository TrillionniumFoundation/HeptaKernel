# Native common VFS integration: retained current qualification

**PASS for the bounded component campaigns; full Linux acceptance remains HOLD.**

The tested source consists of base commit
`793531d8bbd27faa3dd3d9f87320ccc3fb6c9fb7` plus the sixteen exact file hashes in
[`summary.json`](summary.json). A private frozen checkout prevents concurrent
repository edits from changing the qualified source. The summary is specific
to these bytes and does not qualify subsequent changes.

## Results

| Actual guest suite | PC/Q35 runs |
|---|---:|
| `preadv2` / `pwritev2` | 8 |
| `preadv` / `pwritev` | 6 |
| `readv` / `writev` | 6 |
| Unified native routing | 8 |
| Direct user writes | 6 |
| Dense seeking | 4 |
| Legacy open | 2 |
| Open-description queries | 4 |
| `close_range` | 4 |
| Descriptor replacement | 10 |
| Shared file status flags | 10 |
| **Total** | **68** |

These comprise 22 normal passes, 40 detected compiled implementation controls
and 6 required refusals. Every campaign's worker returned zero and its outer
source reread passed. Production bundles retain 24 objects. The unified router
and staging controls use 25 objects and exercise the locked 32-object consumer.

The host campaign records 31,650 complete native calls: 29,028 model comparisons
and 2,622 actual Linux syscall comparisons. Its 52 protected-memory calls and
17 compiled-control calls are separate from that count. All controls were
detected. The observed Linux host is 6.18.64, not the pinned 7.3.4 reference;
216 explicit bounded-profile exclusions remain in the original report.

## Exact archive format

One content-addressed archive retains all twelve complete campaign directories,
their logs, and the sixteen candidate source files. The manifest maps each
original logical path to its original size, POSIX mode and SHA-256. Equal file
bytes occupy one `blobs/<sha256>` entry. Reports, generated executables,
compiled controls, raw guest records and the original 44,947,181-byte compressed
native-call recording are preserved without transformation. External compiler
and emulator identities and invocation commands are retained; this is not a
self-contained installation of those external tools.

- Original logical paths: **28,288**.
- Unique byte objects: **2,412**.
- Original logical bytes: **1,352,573,204**.
- Joined compressed archive: **25,130,448 bytes**.
- SHA-256: `59ca6b7db188549686c83ed2f7d60dc1a72e7487b5ae66d3f4410e4d94912ce7`.

[`archive-parts.json`](archive-parts.json) specifies the twelve ordered parts,
each at most 2 MiB, with individual and whole-archive hashes. Concatenating those
parts in the listed order reconstructs `evidence.tar.xz`. Its first member is
`manifest.json`, identical to the decompressed [`manifest.json.gz`](manifest.json.gz).
The full joined archive is not separately stored in the repository.

Verify every archive part, unique byte object and reconstruction mapping:

```sh
python3 validation/native-vfs-common-integration-20261210/verify_evidence.py
```

To also recreate every original logical file and verify its restored bytes and
mode, choose an absent directory:

```sh
python3 validation/native-vfs-common-integration-20261210/verify_evidence.py \
  --extract /tmp/heptakernel-vfs-evidence
```

The latter command was actually executed against this package; its successful
result is [`archive-readback.json`](archive-readback.json). Both the independent
verifier and the packaging script are retained here.

## Earlier interrupted attempts

Before the private snapshot, eight v2 guest cases completed internally but the
outer reread correctly rejected a concurrently changed source file. Another
attempt failed because a relative QEMU launcher was resolved after changing the
worker's directory. The executor then reset its temporary filesystems; their
original raw artifacts are unavailable. This loss and the uncompleted host and
legacy runs are recorded in the summary. Those attempts receive no credit.

The current qualification's full evidence is retained here. General Linux
compatibility, arbitrary faultable user memory, concurrency, persistent storage
and an entirely HIA bootstrap are not established by these bounded tests. See
[the current composition note](../../docs/native-vfs-common-integration.md).
