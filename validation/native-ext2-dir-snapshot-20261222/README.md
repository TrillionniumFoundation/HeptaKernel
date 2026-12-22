# Native ext2 directory snapshot evidence

This package records resident ext2-directory conversion and actual composition
with the existing dirent64 HIA emitter. It does not establish a mounted ext2
filesystem, FD/OFD integration, usercopy, a complete syscall or default boot.

| Actual operation | New campaign | Saved re-execution |
| --- | ---: | ---: |
| Correct snapshot HIA calls | 816 | 816 |
| Downstream dirent64 HIA calls | 316 | 316 |
| Wrong-implementation HIA control calls | 3 | 3 |
| Native ABI gate calls | 5 | 5 |
| Snapshot / emitter / control / gate compilations | 2 / 2 / 6 / 1 | 0 / 0 / 0 / 0 |
| Guest executions | 0 | 0 |

780 deterministic cases plus 36 real-fixture snapshot calls cover the input
contract. The 1 MiB directory's first, last-record and EOF cursors were really
called. Six e2fsprogs directory exports were fully drained through both native
components, recovering all 249 live records against independent debugfs
inode/name/type listings and next-live cookies. No mounted Linux ext2 syscall
was performed. The fixture generation's original 28 commands are separate
from this campaign, which executes no new e2fsprogs commands.

Earlier compiler diagnostics are retained separately: 26 actual compiler
launches (six exit 0, twenty exit 2), zero native-function calls. Their failures
were not rewritten or counted among the 11 fresh campaign compilations.
The original root independent review is also included, with zero extra
native calls. Saved verification re-executes retained calls; it is not an
authentication theorem for an arbitrary malicious report author.

## Reports

- Native: 661,172 bytes, SHA-256
  `1b88b94c9e48f5ba8f11928a1c53b35aa67e3de3ce78c118f0cd5676b4229866`.
- Saved: 8,756 bytes, SHA-256
  `225863647bb232da8b06259317364747aa48cc646671483d037f0054a4efcdb3`.
- Snapshot object: 17,440 bytes, SHA-256
  `de197909be52faa0d53ddf130885e1d0bb7dcdc41b18750a8519b3bc2a2e24a7`.

## Archive

`raw-evidence.tar.xz` is 934,736 bytes, SHA-256
`a93c65267d016a103ccf7d20b0ce50834f0db89204dcb90f2b3d43ee9331049d`.
Readback checks all 559 members, including the embedded manifest:
558 payload files, 16,150,807 payload bytes. Complete bytes, size, mode and
membership were checked, then the original files were reread unchanged.

The archive includes full native/saved journals and raw process streams,
all exact source/locks, objects and loaded-library receipts, original
Core/Views qualification inputs, fixture/reference-generation records and
all earlier diagnostic failures. It does not replace these streams with
summary counts.

Restore members under the original canonical workspace
`/workspace/scratch/6caa50edc224`; both the snapshot tree and sibling qualified
tool paths are retained. Original absolute receipt paths are not rewritten.
Strict saved replay also requires the exact recorded Python/ld/nm identities
and compatible host libraries; that host runtime is not distributed here.
Alternatively, run a fresh campaign with qualified tools.

Use summary.json, manifest.json and readback.json as review entry points.
The [component documentation](../../docs/native-ext2-dir-snapshot.md) gives
the ABI, error precedence, commit semantics and exact CLI.
