# Complete native ext2 regular-file pointer trees

The HIA reader now traverses direct, single-, double- and triple-indirect
regular-file mappings without changing the borrowed-view request ABI or compiler.
The importer retains the complete current reader body, with only its private
entry definition renamed. The [source delta](../validation/native-ext2-indirect-20261211/source-delta.json)
records that only `map_block` and `read_preflight` changed; the other 17 reader
functions remain byte-identical to the preceding qualified version.

## Mapping and publication

For block size `B`, an indirect block contains `N = B / 4` little-endian pointers.
The mapper selects the 12 direct entries or the inode's single, double or triple
root, then descends at most three levels. Index extraction uses bounded shifts
and masks. Wide logical positions never pass through the separate 32-bit
geometry divider. Each nonzero root, intermediate pointer and data block passes
the existing range/allocation check before dereference. A zero pointer at any
depth denotes an absent subtree and returns zeros. The entire selected range
is preflighted before the first output store, under the existing resident,
immutable-input and disjoint-output caller contract.

The regular-file tree has `12 + N + N*N + N*N*N` addressable blocks. This is a
disk-format capacity, distinct from Linux's file-size policy:

| Block size | Raw tree capacity, bytes | Pinned Linux x86-64 `s_maxbytes`, bytes |
| ---: | ---: | ---: |
| 1,024 | 17,247,252,480 | 17,247,252,480 |
| 2,048 | 275,415,851,008 | 275,415,851,008 |
| 4,096 | 4,402,345,721,856 | 2,196,873,666,560 |

Linux also accounts for the 32-bit `i_blocks` sector budget and indirect
metadata. This comparison uses `ext2_max_size` and its `sb->s_maxbytes`
assignment in [the pinned `fs/ext2/super.c`](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/super.c),
whose SHA-256 is
`66ded1d137bf973474bc4dec4d4014c18615bda9e3fa10e62a97df36e27ffdce`.
High-end 4 KiB sparse cases qualify raw tree traversal; they do not establish
Linux maximum-file-size equivalence.

At the regular-file checkpoint recorded below, directories retained a
`(12 + N) * B` cap. The current directory extension removes that obsolete
single-indirect cap, as described in the next section. Other limits remain:
one read requests at most 1 MiB, a resident image is at most 1 GiB, and the
resident importer accepts two distinct files of at most 4,096 bytes each.
Wider mapping does not enlarge that inode store.

## Complete directory pointer trees

The directory scanner now admits the same `12 + N + N*N + N*N*N` mapping
capacity as the regular-file mapper. It reuses the existing checked walk at
every directory block; only the capacity calculation in `dir_find` changes.
All other reader functions and the rest of the directory scanner retain
their original bodies. The importer embeds the complete updated reader with
the same private entry rename, and its source-closure identities are updated
together with the parser.

Directories still require a zero high size word, a nonzero block-aligned size,
and no holes. Their effective maximum remains the largest block-aligned value
below `2^32`; the one-GiB resident-image bound is unchanged. With admitted
block sizes 1,024, 2,048 and 4,096, the capacity calculation is below `2^43`
bytes and every intermediate fits u64. The retained per-block walk checks
allocation and range for each selected indirect/data block. The retained
per-record scan validates the complete visited directory even after finding
a match, so an invalid later record or duplicate matching name still refuses
before any output write.

The historical native campaigns below bind the earlier regular-file source.
They do not qualify the changed directory-capacity branch; current-source
directory campaigns are recorded separately.

## Source-bound qualification

The [complete evidence capsule](../validation/native-ext2-indirect-20261211/README.md)
retains seven independent campaigns against the final source inputs:

| Campaign | Result |
| --- | --- |
| New full-tree host | 198 calls; 192 reference spans; 3,364,728 file bytes and 288 stat bytes |
| Existing parser host | 476 calls; 378,424 file bytes and 2,256 stat bytes |
| Existing VFS host | 476 calls; 184 imports and 292 unchanged-owner operations |
| New full-tree device | Six PC/Q35 × 1/2/4 KiB boots; 396 parser calls; 6,730,032 returned file/stat bytes |
| Existing device reader | Six boots; 48 parser calls |
| Existing disk ELF execution | Four actual CPL3 executions and two exact format refusals |
| Existing disk-to-VFS chain | Four positive owner chains and two atomic second-file refusals |

The four guest campaigns total 24 boots and 196,608 native sector reads.
Each compares all 25,165,824 bytes of its six backing disks and native snapshots.
Complete outputs, untouched suffixes, guards, immutable requests, native text,
direct calls and loaded ELF segments are retained. The new guest also records
complete physical interval separation, paging pages, CR3, stack bounds,
callee-saved registers and IF/DF.

## Independent fixtures and reference reads

`tests/ext2_indirect_fixture_support.py` creates clean 4 MiB physical images
through e2fsprogs. Sparse logical files reach the final tree block without
enormous host payload files. `debugfs` allocates selected blocks; independently
generated contents are written only into those allocated data blocks. `e2fsck`
accepts each completed image. All native images and request plans are frozen
before disk payload generation.

The host reference uses e2fsprogs `ext2fs_namei`, `ext2fs_file_llseek` and
`ext2fs_file_read`. Its bounded spans are compared with both authored contents
and actual native HIA outputs. The C program is a host oracle and is never
linked into the guest or kernel. Its compiler, executable and actual libraries
are identified. A separate reviewer reconstructs contents directly from raw
inodes, pointer trees and allocation bitmaps.

Cases cover every tier boundary, high/final slots, leaf/subtree transitions,
positions above 4 GiB, holes at every stopping depth, a one-MiB cross-boundary
read, partial/exact/past EOF, and zero-length reads. The new campaign uses
ordinary valid filesystems. Refusal propagation at the added depths is reviewed
structurally; no new malformed-image tests at every depth are claimed.

Two old host expectations required double-indirect refusal. They now check the
exact 17-byte read and 21-byte single/double boundary read, with full guards.
The first attempt and this correction are recorded in `iteration-notes.json`.
The VFS host campaign was repeated once after that shared host-build module
froze, to retain exact current source hashes. Nine qualification entry points
explicitly reject optimized Python before argument parsing; 18 entry checks
verify ordinary and optimized `--help`, without native execution credit.

## Reproduction

Use the pinned view compiler and e2fsprogs command-line tools. The host oracle
also requires a C compiler and development headers/libraries (`libext2fs-dev`
and `comerr-dev` on the CI image).

```sh
make test-native-ext2-indirect \
  HEPTA_LINK_VIEWS_COMPILER_DIR=.toolchain/link-views-compiler

make test-native-ext2-indirect-virtio \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=.toolchain/link-views-compiler \
  QEMU=/path/to/qemu-launcher \
  QEMU_BINARY=/path/to/actual/qemu-system-x86_64
```

Each output directory must be new. Override `NATIVE_EXT2_INDIRECT_OUTPUT` or
`NATIVE_EXT2_INDIRECT_VIRTIO_OUTPUT` for later runs. `MKE2FS`, `DEBUGFS` and
`E2FSCK` select tools. For a local e2fsprogs build, `EXT2FS_CFLAGS` supplies
include flags and `EXT2FS_LIBS` supplies libraries; defaults use installed
headers and `-lext2fs -lcom_err`. `CC` selects the reference compiler. The guest
checks the pinned emulator binary separately from its launcher.

Storage CI includes both campaigns and coupled regressions. Retained local
PASS results are separate from pending remote CI. Mounted namespaces,
syscall-time disk ownership, writes/recovery, process/SMP semantics and default
boot remain open. Full Linux acceptance is **HOLD**; no full-scope obligation
is completed by this increment.
