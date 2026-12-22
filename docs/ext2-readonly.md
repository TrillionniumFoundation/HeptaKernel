# Native HIA read-only ext2 image parser

`src/ext2_readonly.hepta` implements ext2 pathname lookup, file metadata and
positional file reads in one native HIA translation unit. Its entry is
`f0(image:readbuf, request:readbuf, output:mutbuf) -> u64`; the machine-readable
contract is [ext2-readonly-abi.json](../compatibility/ext2-readonly-abi.json).
The component reads a complete resident filesystem image. Device transport,
mount ownership and default-boot adoption require separate integration evidence.

The [large-directory increment](ext2-large-directories.md) qualifies lookup
beyond the previous single-indirect directory boundary.

## Compiler and interface

The source uses the existing pinned `hepta.hia.program.link-views.v1` compiler.
Its native executable has SHA-256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`,
recorded in [the view compiler lock](../compatibility/hia-link-views-toolchain-lock.json).
The kernel-tlb compiler's explicit export contract accepts scalar parameters;
it cannot expose this borrowed-view signature. No compiler change is required:
the parser uses ordinary bounded buffer instructions and no privileged device
operations. Three pointer/length views consume the six SysV register words.

The caller supplies valid resident buffers, keeps the image and request
immutable for the entire synchronous call, and keeps output disjoint from
both inputs. These are external transport requirements, not a runtime mapping
or alias proof. Lengths and filesystem offsets are admitted before their reads.
The parser allocates no memory and has no external calls or hidden interpreter.

The request has four little-endian u64 words followed immediately by a pathname,
with exact extent `32 + path_bytes`:

| Offset | Field | Contract |
| --- | --- | --- |
| 0 | Operation | `0` stat, `1` pread |
| 8 | Offset | Zero for stat; less than `2^63` for pread |
| 16 | Count | Zero for stat; at most 1 MiB for pread |
| 24 | Path bytes | 1 through 4,096 |
| 32 | Path | Absolute raw bytes without a terminating or embedded NUL |

Each nonempty component is at most 255 bytes. Repeated separators are accepted.
`.` and `..` resolve through actual directory entries. A trailing slash requires
a directory. This is lookup rooted at the supplied image, with no process
namespace, mounts, Unicode interpretation or credential enforcement. Selecting
a symlink returns `-ELOOP`; the parser does not follow it.

Stat requires at least 48 output bytes and returns 48 after writing six
little-endian u64 values: inode number, mode, byte size, filesystem block size,
`i_blocks` in 512-byte units, and link count. Remaining output bytes stay
unchanged. Both regular files and directories can be inspected.

Pread requires a regular file and an output extent at least as large as the
requested count, even when the eventual result is shorter. It returns the
requested prefix available before EOF, or zero at/after EOF. Bytes beyond the
returned count remain unchanged. Sparse block pointers produce zeros.

## Supported disk format

The image begins at filesystem byte zero and is at most 1 GiB. It may contain
unused trailing bytes beyond the declared filesystem extent; no partition
offset is guessed. Linux-format ext2 revision 0 and revision 1 are supported
with 1,024-, 2,048- or 4,096-byte blocks. Revision 0 uses 128-byte inodes.
Revision 1 admits power-of-two inode sizes from 128 bytes through block size.

Only clean state exactly equal to `EXT2_VALID_FS` is accepted. Feature
admission is explicit:

| Feature word | Allowed mask | Interpretation |
| --- | ---: | --- |
| Compatible | `0x38` | Extended attributes, resize inode and directory-index capability |
| Incompatible | `0x02` | Directory-entry file-type byte |
| Read-only compatible | `0x03` | Sparse superblocks and large files |

Revision 0 requires zero feature words. A directory-index capability does not
admit an indexed inode: `EXT2_INDEX_FL` on a selected inode is refused. Journal,
extents, inline data, encryption, metadata checksums and unknown features are
outside this profile. Accepted inode flags are sync, immutable, append, nodump,
noatime and topdir. They confer no credential or write-enforcement behavior on
this read-only parser.

Regular-file sizes of 2 GiB or greater require revision 1 and the
`LARGE_FILE` read-only-compatible feature, including sizes whose high 32-bit
word is still zero. A size with the signed 64-bit sign bit set is invalid.
Inconsistent size/feature combinations return `-EIO` before output changes.
This follows the `ext2fs_needs_large_file_feature` threshold in the qualified
e2fsprogs 1.47.3 `lib/ext2fs/ext2fs.h` source.

All primary group descriptors are checked before lookup. Block and inode
bitmaps and complete inode tables must lie inside their own groups, with
nonoverlapping bitmap/table ranges. Group counts, inode geometry, fragment/block
agreement, descriptor counts and the complete declared extent are checked with
bounded arithmetic. Selected inode allocation bits must be set; selected
inodes must be linked and undeleted. Every selected nonzero block pointer must
be in range and allocated in the owning group's bitmap. This is bounded
structural admission, not whole-filesystem consistency checking or image
provenance authentication. Backup superblocks and global cross-inode ownership
are not consistency-checked.

Regular-file mapping handles 12 direct pointers plus all single, double and
triple indirect levels. For `N = block_size / 4`, selected logical blocks must
be below `12 + N + N*N + N*N*N`. Every nonzero pointer block and data block is
range- and allocation-checked before dereferencing it. A zero pointer at any
level represents a sparse subtree. The bounded iterative walk descends at most
three pointer levels; it does not divide a wide file offset through the
parser's separate 32-bit geometry divider. The complete requested range is
preflighted before any output write.

This is the raw ext2 pointer-tree capacity. Pinned Linux x86-64 uses the same
limits for 1 KiB and 2 KiB blocks, but its 4 KiB `s_maxbytes` limit is
2,196,873,666,560 bytes, below the raw tree's 4,402,345,721,856 bytes. Sparse
raw-format traversal beyond that Linux limit does not establish Linux file-size
behavior or general VFS compatibility. The one-MiB read and one-GiB resident
image bounds remain unchanged.
The Linux comparison uses `ext2_max_size` and its `sb->s_maxbytes` assignment in
[`fs/ext2/super.c` at the pinned Linux commit](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/super.c).

Directories use the same direct, single-, double- and triple-indirect mapper.
Their size must be nonzero and block-aligned, fit the complete pointer-tree
capacity, and retain a zero high size word. The last condition preserves the
existing 32-bit directory-size limit; the largest aligned size is therefore
`floor((2^32 - 1) / block_size) * block_size`. For each admitted block size,
this is below the complete tree capacity. Every nonzero indirect pointer and
data block is checked before dereference, and directory holes are refused.
Every record in each visited directory is checked
for alignment, block containment, name length, inode-number bounds and supported
file-type encoding. Live names cannot contain NUL or slash. The scan continues
after a matching name so later malformed records and duplicate matching names
cannot hide behind an early success.

## Error publication and limits

All request, filesystem, pathname, inode and selected mapping checks happen
before the first output store. A returned error leaves output byte-for-byte
unchanged. After preflight, copying relies on the immutable image requirement;
concurrent metadata mutation is outside the contract. Inputs stay read-only.

| Error | Meaning in this profile |
| --- | --- |
| `-ENOENT` | Missing entry |
| `-EIO` | Truncation, invalid metadata/geometry, unallocated selected inode/block |
| `-ENOTDIR` | Component or trailing separator requires a directory |
| `-EISDIR` | Pread on a directory |
| `-EINVAL` | Malformed request/path, invalid parameters or short output |
| `-ENAMETOOLONG` | Path or component exceeds its bound |
| `-ELOOP` | Symlink selected |
| `-EOPNOTSUPP` | Unsupported format, state, inode representation, directory extent or selected logical block outside the complete pointer tree |

Results preserve the complete two's-complement 64-bit errno encoding. An
inaccessible or externally aliased buffer violates caller requirements; this
component provides no transport fault recovery.

Host qualification uses separately generated ext2 images and external
filesystem tools for expected results. Compilation and runtime evidence must
refer to the exact candidate. This document itself grants no test credit.
Filesystem writes, recovery, ownership, process VFS/exec integration and complete
Linux obligations remain open. Full Linux acceptance remains **HOLD**.
