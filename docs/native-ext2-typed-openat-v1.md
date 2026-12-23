# Bounded typed ext2 openat, version 1

This ordinary HIA component resolves a captured pathname and opens the result
through the existing typed directory or regular-file owner. This is a source
checkpoint: no new HIA compilation, graph, stack measurement, native call or
guest has run. The default syscall route is not connected.

The B9 owner module, its four exports, 128 functions and qualified objects stay
unchanged. The new module has one public export and one external import.

## Public contract

Export: native_ext2_typed_openat_v1(image:readbuf, context:mutbuf,
captured_path:readbuf) -> u64.

The parameter codes are [6,7,6], result 1, effects 14, contract 1, and six scalar
register words. Context is exactly 1,336,192 bytes. Captured pathname is exactly
4,096 bytes and remains read-only. The two immutable inputs may share reads.
The entire mutable context must be physically disjoint from both. The original
borrowed-view ABI does not perform a runtime physical-alias check.

Success returns FD 0 through 7. Errors are negative Linux errno encoded as u64.
The caller supplies resident buffers and a complete immutable image. This entry
does not dereference a user pointer or perform pathname usercopy.

| Request range | Treatment |
| --- | --- |
| 0:8 | Full-width syscall number, exactly 257 |
| 24:32 | Dirfd, low 32 bits |
| 32:40 | Original pathname pointer, opaque and never dereferenced |
| 40:48 | Flags, low 32 bits |
| 48:56 | Mode ignored for the non-creating profile |
| 0:128 | Every byte preserved on every normal return |

A full-width syscall whose low bits are 257 does not select this entry.
No request fields are temporarily replaced by an inode or flags. The two
private versioned adapters receive those values as explicit scalar arguments.

## Flags and raw pathname bytes

Accepted low-32-bit flags are 0, 65,536 (O_DIRECTORY), 524,288 (O_CLOEXEC), or
589,824 (both). These are read-only opens. A regular target with O_DIRECTORY
returns ENOTDIR. Other flags or write access return EOPNOTSUPP at this bounded
profile gate. This is not the complete Linux open flag space.

The first NUL terminates the name. An initial NUL is ENOENT; a 4,096-byte page
without NUL is ENAMETOOLONG. Up to 4,095 bytes may precede the terminator.
The resolver receives a read-only subview ending exactly at that NUL.
The suffix is ignored and preserved. Components are at most 255 bytes.
Names are raw Linux bytes; non-UTF-8 bytes are accepted.

Repeated slashes are accepted. A trailing slash requires a directory.
Absolute paths start at mountless inode 2 and ignore dirfd after the common
outer gates. Relative AT_FDCWD, low32 4294967196, means an explicitly fixed
inode-2 cwd. This is not a process cwd lifecycle.

A relative actual FD uses the original low32 lookup. Absent/out-of-range FD
returns EBADF; kind 1 or 3 returns ENOTDIR. Kind 2 supplies the real ext2 inode
and bound size. Original superblock/inode gates run first, preserving their
ELOOP, EOPNOTSUPP and structural EIO. Only after admission does a non-directory
type or typed-size mismatch become the new binding EIO. The original owner
bound check already rejects a kind-2 size of zero.

## Dot and parent paths

A dot component means the admitted current directory and does not query a
literal disk dot entry. At inode 2, dot-dot clamps to inode 2. At any other inode,
dot-dot returns EOPNOTSUPP.

Non-root parent traversal is an explicit remaining gap. No VFS parent relation
is inferred from a disk dot-dot record or fabricated from a directory FD.
A successor needs admitted parent-path semantics, including mount/rename
constraints, before this can qualify as complete openat. Selected symlinks
return the original ELOOP; this version does not follow them. Final type comes
from inode mode, not dirent dtype or the owner's carrier inode.

## Error priority

1. Exact context/path shape.
2. Complete original owner header, canonical state, mirror and typed rows.
3. Full-width syscall number.
4. Four-flag profile.
5. Original read-only FD/OFD capacity and generation planning.
6. First NUL and empty/missing-terminator rejection.
7. Absolute root, fixed-root cwd or typed relative FD.
8. Original superblock/inode gates; then relative type/size binding.
9. Each component: current inode/type, length, dot semantics, then ordinary-name
   directory geometry and complete original dir_find.
10. Final inode/type admission, then unchanged adapter checks and publication.

Capacity before empty/no-NUL is grounded in complete fs/open.c, fs/namei.c and
include/linux/file.h from Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The filename or error value is formed
before FD_ADD, but __FD_PREPARE_INIT obtains a free FD before evaluating its
do_file_open expression; that function then checks pathname errors. The full
files and identities are in the new Linux source lock. No Linux syscall
comparison was executed for this source checkpoint.

Searched directories are nonempty, aligned to the actual 1/2/4 KiB block size,
at most 1 MiB, and no larger than the declared volume. Original dir_find scans
the entire directory: a second match of the selected name is EIO even for the
same inode, and a malformed later record rejects an earlier match. It does not
prove uniqueness for all unselected names or allocation of every unselected
inode.

Root and final-dot opens use the original linearizer's metadata and full mapped
payload preflight. They add no unnecessary dirent-record scan. Thus open and a
later directory-record consumer validate different properties.

## Mutation and derivation

Preparation only reads. Its private result is (kind << 32) | inode_u32, with
kind 2 for directory or 3 for regular. Values are below 2^63 and distinct from
negative errno. The preparation frame returns before the adapter call.

Preparation errors preserve every root. Regular adapter errors preserve every
root. A normal directory adapter error may change only context[23328:23336],
the eight-byte query. Every other context byte, the entire image/path roots,
and all request bytes remain unchanged.

The narrow directory error boundary follows the pinned linearizer: all
refusals precede copying, and edl_read_copy has one normal return of the
nonnegative requested count. This assumes immutable input, exclusive buffers
and no synchronous memory fault; it is not physical fault rollback.

Success keeps the original FD/OFD publication, typed rows and mirror refresh.
A successful directory open also writes the private linear payload. Image and
captured pathname remain read-only, and request[0:128] remains unchanged.

The author pins complete old owner source/ABI, raw ext2 parser, directory
linearizer/ABI, original Disjoint lock and all three Linux sources. The
materialized module has 52 functions, 295 blocks and 1,839 source IR
instructions, within unchanged ordinary limits 128/1536/8192. These are source
counts, not compiler or stack results.

It retains 35 complete old owner helpers. The original two-open closure has
36 functions and only the linearizer as an external call. The two adapters
invert through 14 and 16 explicit changes to their complete original bodies;
publication tails are byte-identical.

The parser closure starts at both resolve and super_validate. Resolve alone
reaches 13 functions; the independent filesystem-admission root gives 14.
Eight functions are shared with the exact original owner metadata helpers.
Every parser function has a complete inverse; only resolve receives ten
enumerated changes. No approximate second inode parser was introduced.

## Source evidence and remaining qualification

Root review found the first draft's incorrect resolve-only closure assertion
before any execution. Both original draft files are preserved. The corrected
author and all 11 reviewed controls then passed in one isolated Python process.

Controls interpret actual new HIA IR with explicitly synthetic models for old
helpers. They cover eight incorrect IR variants, raw names/capture bounds,
error priority, request preservation, complete inverses and the eight-byte
directory refusal boundary. These models are not native admission or complete
raw-ext2/owner goldens; the separate independent model suite supplies that layer.

The source audit recorded 14 actual project reads with full byte/mode snapshots.
All 377 prior candidate files remained unchanged, and only HIA/ABI were
generated. Original author/test stdout and stderr, request/terminal records,
and complete before/after inventories were retained.

New HIA compiler, decoder, gate, native library, native call, privileged and
guest counts are all zero. Original-tool compilation, graph/link checks,
native behavior and whole-caller stack remain separate gates. Stack must obey
the unchanged policy:

    3 * (complete_body_bound + 8) + 4096 <= 65536

No old graph's stack credit is inherited. Default runtime, usercopy, task
ownership transfer, memory leases, permissions, mounts and complete Linux openat
remain outside this checkpoint. Full Linux acceptance stays HOLD.

The author exposes SOURCE_REL, ABI_REL, EXPORT, IMPORT, PINS, source_paths()
and check(). Check reports actual function counts and complete inverses.
The Python --write mode materializes HIA/ABI; --check verifies them.
Source controls are tests/test_author_ext2_typed_openat_v1.py.
