# Native ext2 to resident VFS evidence — December 11, 2026

Both retained campaigns pass. Full Linux acceptance remains **HOLD**.

The native importer resolves and completely preflights two distinct ext2 files,
each at most 4,096 bytes, before initializing an entirely zero canonical VFS
state. The unchanged native owners then consume these private resident copies.
This supplies a concrete path from actual virtio disk data into the existing
file-descriptor graph. Namespace aliases remain explicit caller configuration.

## Results

| Campaign | Retained result |
| --- | --- |
| Host, four real ext2 geometries | 476 native calls: 184 import and 292 unchanged-owner calls |
| Host error semantics | 204 expected refusals, including second-file failure without publication |
| Host file bytes | 45,436 imported bytes and 45,880 descriptor-read bytes compared |
| PC/Q35 device campaign | Four positive boots and two exact missing-second-file refusals |
| Native guest operations | 82: 10 import, 12 open, 32 read, 8 seek, 20 lifecycle |
| Native block transport | 6 snapshots, 49,152 completed reads, 182,371 polling iterations |
| Complete state and user comparisons | 1,479,936 canonical-state and 671,744 user bytes |
| Complete reply and request comparisons | 15,744 reply and 36,736 request-storage bytes |
| Complete device data | 25,165,824 disk bytes and 25,165,824 RAM snapshot bytes |

The host reuses the existing independent VFS model, seeded with file contents
created by e2fsprogs and independently dumped by debugfs. Every call preserves
the same native canonical allocation across the operation history. It covers
independent open cursors, dup aliases, positional reads without cursor changes,
short reads, EOF, zero-length reads, table capacity, close and descriptor reuse.
Imports cover empty, sparse, exact-capacity and oversized files, distinct inode
identity, request framing and nonzero-destination refusal.

Both guest images are frozen before any disk or payload is authored.
The four positive guests observe the shared cursor advancing from 0 to 31 to
68, then seeking to 4,079 and reaching EOF at 4,096. The second file returns
3,073 bytes. A closed descriptor returns EBADF; reopening reuses the first
available slot. Re-importing initialized state returns EBUSY without changes.
The refusal guests return full-width ENOENT and preserve every destination byte.

## Code and execution identity

The importer uses the existing locked subview compiler. Its complete original
ext2 parser suffix is unchanged apart from its private entry-definition rename.
Existing VFS owner bodies are unchanged under explicit profile/export adapters.
Each native object is compiled twice with an empty PATH. Host verification
checks both shared-library text and actual loaded text. Guest verification
binds the full text, actual direct CALL and continuation, and PT_LOAD file bytes
in both ELF64 and converted ELF32 images.

Guest observations retain all operand-root guards, stack guards, registers,
stack pointers, IF/DF, the actual CR3, paging pages, and complete physical
interval separation. The execution-pin tail is observed even when an owner
receives only the first 8,992 bytes of the 9,024-byte state. Complete immutable
disk snapshots and backing disks are compared independently of file results.

The [host report](host-report.json), [guest report](guest-report.json),
[source-bound summary](summary.json) and [whole-project check](whole-project-closure.json)
remain separate records. The whole-project check is an inventory/evidence gate,
not a claim that its uncompleted Linux obligations passed.

## Complete original artifacts

| Archive | Files | Uncompressed bytes | Archive bytes |
| --- | ---: | ---: | ---: |
| [Host evidence](host-evidence.tar.xz) | 549 | 22,186,574 | 1,662,196 |
| [Guest evidence](guest-evidence.tar.xz) | 758 | 62,776,401 | 886,128 |

Host archive SHA-256:
`94475a5451b04c7eaa28f30396aa0415565b752254f6f97b67192e3d9ac491fe`

Guest archive SHA-256:
`82cf3f0fdf729dc08ace2affdd2e067f1a4f98effa466ff8786437a82ae68a2d`

The host archive prefix is `host/`; the guest prefix is `native-ext2-vfs-r1/`.
Original reports retain their recorded execution paths. The two artifact
indexes map every archived path to its size, mode and SHA-256; every member was
reread and verified after compression. The guest archive includes all 756
qualified artifacts plus the original report and manifest. Native input files,
objects, both linked formats, independent disks, expected bytes and raw traces
are retained. Neither archive requires reconstruction of random fixture data.

To reproduce, use the two Make targets documented in
[the importer contract](../../docs/ext2-vfs-import.md). The CI workflow reproduces
the same locked compilers before running those targets' commands. Recorded
local PASS results are distinct from any pending remote CI run.

## Remaining scope

These guest calls execute directly at CPL0. This increment does not establish
a new SYSCALL/CPL3 composition, mounted ext2 namespace, per-read disk backend,
filesystem writeback, process-owned descriptor lifetime, SMP or default boot.
The imported resident copies retain the existing RAM owners' write and truncate
semantics; the source disk stays unchanged. It is not a read-only mount.
The entire Linux source/behavior target remains unchanged.
