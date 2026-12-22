# ext2 directory volume bound and current exec-start parser

Directory lookup now requires its logical size to fit inside the declared filesystem volume. The previous complete pointer-tree capacity exceeds every admitted directory size and did not constrain repeated traversal of aliased physical blocks in a corrupt image. The new check returns EIO before scanning an oversized parent. Extra bytes after the declared volume cannot increase this limit.

The change is confined to `dir_find` and its retained resident-import copy. The other 18 reader functions, importer prefix, regular sparse-file mapping and original request/superblock/current-inode admission order are preserved. Terminal directory stat and pread retain their previous behavior. This necessary volume bound does not establish global filesystem consistency or reject every physical alias.

## Actual qualification

| Campaign | Actual result |
| --- | --- |
| Large-directory host | 135 native calls, including 102 preserving refusals |
| Fresh fsck-clean directory host | 12 native calls on three 1/2/4 KiB images |
| Original parser regression | 476 calls including seven guard-page probes; 380,680 exact output bytes |
| Resident VFS import and owners | 476 calls: 184 imports and 292 owner operations; 204 preserving refusals |
| PC and Q35 component guests | Two actual boots, 16 parser calls and 16,384 native sector reads |
| Exec-start with real retained HIA providers | 54 coordinator calls |
| Separate controlled exec-start providers | 114 coordinator calls; zero original-provider execution credit |

The 1,099 directory/parser/VFS host calls are separate from exec-start, the 11 bounded old-reader control calls and guest execution. New filesystem campaigns use captured e2fsprogs 1.47.0 and read-only `e2fsck -fn`. Both guest disks remain unchanged; the observer compares complete disks, native snapshots and result buffers.

## Fixed object binding

The first complete default build stopped at the old exec-start parser object pin. Its retained fetch and prepare graphs had already compiled the current sources. A fresh six-object build double-compiled every object with an empty PATH and passed the unchanged six-object/eleven-record/six-relocation admission gate. All five retained objects match those predecessor artifacts byte-for-byte; the four non-parser objects also retain their prior fixed identities.

Only the parser literal in `RETAINED_SHA256` changes to the newly qualified adapted-parser object. Source, ABI, complete-object, loaded-text, graph and post-build comparisons remain intact. The original positive and negative exec-start test and model remain byte-identical to the referenced repository version. Independent saved-trace replay checked 715,950,144 root bytes and 32,256 guard bytes. The standalone graph requires 64,912 of its fixed 65,536 stack bytes; the complete runtime proof is a separate gate.

## Evidence and scope

[summary.json](summary.json) records exact source/object identities, report and independent-review digests, and three complete read-back archive identities. The archives are retained in the working evidence collection; they are not binary attachments to this repository checkpoint. Packaging and later readback add zero execution credit. Original missing-source recovery and old-pin failures remain separate from successful fresh runs.

This checkpoint qualifies the listed components and exec-start paths. Complete default-image/guest-matrix qualification, mounted namespaces, per-read disk ownership, persistence and concurrent filesystem ownership remain separate work. Full Linux acceptance remains **HOLD**.
