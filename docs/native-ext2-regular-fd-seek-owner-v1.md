# Typed ext2 regular-file seek, version 1

This ordinary HIA owner extends the frozen regular-stack module with typed
regular-file seek. It retains the four public exports, two provider imports,
three disjoint resident roots, eight descriptor slots, canonical OFD state,
typed sidecars and complete mirror. The dispatcher routes syscall number 8
for kind 3 to the new implementation. Directory and in-memory descriptors
keep their complete existing seek paths.

The source is derived from
[233a782](https://github.com/TrillionniumFoundation/HeptaKernel/commit/233a782ec444ff4bb76b50d5ec347f9922f2e18b).
An ordered eight-edit inverse recovers the complete 235,056-byte parent.
Only the original dispatcher changes; 125 other complete functions remain
byte-identical. Two private functions implement position arithmetic and the
combined metadata/maximum admission with cursor transaction. The active
module contains 128 functions. No public shape or imported provider changes.

The first 129-function source exceeded the unchanged ordinary payload
capacity of 128. Its first graph attempt completed two enumeration compiler
processes and then received exit 2 from the owner compiler; no gate, link,
stack measurement or subject call was reached. This revision merges the
read-only metadata blocks into the seek transaction, preserving their error
order and the pure position function. Source authoring now checks the pinned
function, block and instruction-line bounds before producing artifacts.
The compiler, its ordinary capacity lock, and the stack policy are unchanged.

## Linux semantics and filesystem maximum

The fixed Linux baseline is
[7595a62](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
Its [ext2 file operations](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/file.c)
select generic_file_llseek.
[The seek implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c)
uses the filesystem maximum, signed offset arithmetic, and generic DATA/HOLE
rules. [ext2_max_size](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/super.c)
accounts for both indirect-block addressing and the 32-bit sector accounting
limit. Its result differs from raw triple-indirect capacity.

| Admitted filesystem block size | Maximum seek position, inclusive |
| --- | ---: |
| 1,024 bytes | 17,247,252,480 |
| 2,048 bytes | 275,415,851,008 |
| 4,096 bytes | 2,196,873,666,560 |

The independent Python model computes the complete ext2 maximum formula.
The HIA admission helper selects the corresponding value only after the
original superblock/inode parser admits the block profile, inode type and
bound logical size.

| Low 32 bits of whence | Position and errors |
| --- | --- |
| SET, 0 | Signed offset, bounded by the filesystem maximum. |
| CUR, 1 | Current shared position plus signed offset. A zero-offset query returns the current value immediately. |
| END, 2 | Bound logical EOF plus signed offset, then the same range check. |
| DATA, 3 | Offset below EOF returns that offset, subject to the range check. Negative offsets and offsets at or above EOF return ENXIO. |
| HOLE, 4 | Offset below EOF returns EOF, subject to the range check. Negative offsets and offsets at or above EOF return ENXIO. |
| Other values | EINVAL before image access. |

This is the baseline ext2 generic DATA/HOLE behavior: sparse block pointers
are not consulted. The logical file is treated as data with a virtual hole
at EOF. Descriptor and whence arguments use their existing low-32-bit
normalization. The syscall number remains full-width, and the offset remains
a full signed 64-bit off_t represented in a u64 word.

## Transaction and error order

Exact context/output shapes and the original common guard run first. The
full canonical graph, mirror and all typed rows must agree. Known descriptor
operations then resolve the low-32-bit descriptor; EBADF precedes origin or
image examination.

For a kind-3 seek, an invalid origin returns EINVAL. CUR with offset zero
returns the current OFD position without image reads or writes, including a
terminal generation. Every other seek first reuses the original superblock
and inode admission, requires regular type and matching bound size, and then
computes the position. Errors preserve all three complete roots.

An unchanged successful position preserves every context byte. A changed
position invokes the unchanged dfo_commit_cursor: generation UINT64_MAX
returns EOVERFLOW before writing; otherwise the OFD generation increases
once, the shared cursor changes, live typed generation is refreshed, and
the complete canonical mirror is copied. Aliases therefore observe one
shared position. Independent opens start at zero, and final close followed
by descriptor/OFD reuse starts a new binding at zero.

The selected-case observer checks the complete output and context. A
successful changed position may alter only the target canonical generation
and cursor, its typed generation, and the corresponding mirror words.
Image, output, descriptor references, inode payloads, request bytes and
unrelated state remain unchanged.

## Source qualification and replay

The independent source test interprets the actual pure HIA position
function using only its declared arithmetic, comparisons and branches.
It compares those results with signed arbitrary-precision mathematics,
including real filesystem and signed-64-bit boundary values and a complete
small signed domain. These are source-level executions.

The model matrix contains 152 new seek golden cases, 181 unchanged regular
cases, and two continuous model flows of 25 and 23 calls. Cases include
shared aliases, independent opens, cross-kind dup2 replacement, final close
and reuse, terminal generations, full-width offsets, high-word arguments,
empty files, large sparse metadata, invalid origins, corrupt images, and
strict mutation ranges. Eight prior unsupported-seek goldens are versioned
by the new seek contract; the old files and their published evidence remain
unchanged.

The metadata profile already admits some logical-size fixtures above the
filesystem seek limit. Such fixtures exercise position rejection and
negative END offsets; their presence does not establish Linux mount or
inode-loading equivalence for those images.

Run from a checkout with the pinned ancestors:

    python3 -I -S -B tools/author_ext2_regular_fd_seek_owner_v1.py --check
    python3 -I -S -B tests/test_author_ext2_regular_fd_seek_owner_v1.py

## Integration boundary

The caller supplies the same immutable complete image throughout each
typed binding lifetime and exclusively owns the context/output during a
call. The image identity and physical lifetime are external premises.
This profile does not implement data reads/writes, pathname openat, faultable
user copying, concurrent OFD access, or an actual syscall-entry path.

This source version requires its own fresh object graph, original ordinary
ABI admission, complete stack measurements and native observations.
The unchanged policy is required = 3 × (complete body + 8) + 4096 ≤ 65536. The 8 bytes account for the return address. Previous graphs supply no machine
stack or native-call credit for these new bytes. Default kernel adoption
and full Linux acceptance remain separate integration work.
