# Native ext2 import into the canonical resident VFS

`src/ext2_vfs_import.hepta` initializes the existing 9,024-byte VFS state from
two actual files in an immutable ext2 image. The native ext2 implementation
resolves both paths, checks their complete represented data ranges, and copies
their bytes into the two resident inode slots. The unchanged native VFS owners
can then open those slots through their existing namespace, allocate and share
descriptions, read or seek them, and close descriptors.

This connects disk-derived data to the existing descriptor graph. Subsequent
reads use the resident inode copies. The importer does not install an ext2
mount, perform disk I/O on each read, or add a filesystem callback to the
existing read-stage owner. The original RAM owners retain their write and
truncate behavior when called; such operations affect the private resident
copies, never the source image. Full Linux acceptance remains **HOLD**.

## Public contract

The standalone source uses the existing checked-subview compiler profile,
`hepta.hia.program.subviews.v1`, without changing its compiler or lock. It
exports:

```text
ext2_vfs_import(image: readbuf, request: readbuf, state: mutbuf) -> u64
effects(read, write, trap)
```

The three views occupy the six ordinary SysV argument registers as
pointer/length pairs. RAX contains zero on success or a negative errno encoded
in the full 64-bit word. No external symbols are imported by the object.

All storage must remain accessible and stable for the synchronous call. The
destination must be exclusively owned and physically disjoint from both read
roots. The read roots may overlap each other. The entry does not establish
physical ownership, recover machine faults, synchronize concurrent callers, or
validate the caller's authority to read a disk or replace process state.

The destination length must be exactly **9,024 bytes**, and every byte must be
zero. This is initialization of an unpublished state. Any nonzero destination
is refused before any request or image payload is read. Root lengths are
checked first.

### Request

All words are little-endian u64. The request is an outer 16-byte header followed
by two complete ext2 zero-count pread packets:

| Offset | Contents |
| --- | --- |
| 0 | Byte length of packet A, between 33 and 4,128 |
| 8 | Byte length of packet B, between 33 and 4,128 |
| 16 | Packet A |
| 16 + length A | Packet B |

The total request length must equal `16 + length A + length B`, with no padding
or suffix. Each nested packet has the original parser's layout:

| Packet offset | Contents |
| --- | --- |
| 0 | Operation 1, pread |
| 8 | Offset 0 |
| 16 | Requested count 0 |
| 24 | Absolute pathname byte length |
| 32 | Exact pathname bytes, without a terminating NUL |

The fixed operation, offset and count make the original parser invocation a
write-free probe. A stat packet or nonzero read request is refused before the
parser can write anything. The original pathname rules and filesystem checks
apply, including the 4,096-byte path bound and 255-byte component bound.

Packet A supplies canonical inode ID 1; packet B supplies canonical inode ID 2.
Each resolved file must be a supported regular file with size at most 4,096
bytes. The two paths must resolve to distinct on-disk inodes. A duplicate inode,
including a hard-link alias, is refused: this importer does not split one
on-disk identity into two unrelated canonical identities.

Disk inode numbers never become descriptor object IDs. Names in the old VFS
remain the separately supplied dynamic 96-byte namespace, whose rows explicitly
map a bounded alias to canonical inode 1 or 2. For example, a caller can bind
`alpha` to the imported `/vfs/alpha.bin` and `beta` to `/vfs/beta.bin`. That
configuration is not a mounted path traversal. The unchanged open owner still
validates the whole namespace on applicable opens.

### Resulting canonical state

| Region | Successful contents |
| --- | --- |
| 0–255 | Eight closed descriptor records, all zero |
| 256–383 | Eight descriptor sidecars, all zero |
| 384–767 | Eight unused open-file descriptions, all zero |
| 768 | Inode 1 generation, 1 |
| 776 | Inode 1 logical size |
| 784–4,879 | Inode 1 payload, then a zero-filled unused tail |
| 4,880 | Inode 2 generation, 1 |
| 4,888 | Inode 2 logical size |
| 4,896–8,991 | Inode 2 payload, then a zero-filled unused tail |
| 8,992–9,023 | Exec pin words `[3544385981132393288, 1, 0, 0]` |

Empty files still receive generation 1. Sparse holes become actual zero bytes
through the original ext2 copy helper. The initial execution pin is valid and
inactive. Descriptor creation, lowest-slot selection, generation advancement,
shared cursors, positional-read behavior and descriptor closure remain the
responsibility of the existing native owners after initialization.

## Admission, errors and publication

The entry first checks both root lengths, then scans the complete destination
for zero bytes. It next checks the bounded outer packet lengths and their
exact total. Packet A is processed completely before packet B. Each packet's
operation/offset/count is checked, followed by the original ext2 zero-count
probe, inode resolution, the 4,096-byte size bound, and the original full-file
read preflight. Both files and the distinct-inode condition must pass before
the first destination store.

| Condition | Result |
| --- | --- |
| Wrong root/packet shape, unsupported nested packet fields, duplicate disk inode | `-EINVAL` |
| Any nonzero destination byte | `-EBUSY` |
| Either represented regular file exceeds 4,096 bytes | `-EFBIG` |
| Filesystem, pathname, inode or selected data-mapping refusal | Original ext2 negative errno |
| Successful publication | 0 |

Every normally returned error preserves every destination byte. Both read
roots are always unchanged. In particular, failure in the second file cannot
publish the first file. Re-importing a successfully initialized destination
returns `-EBUSY`, even if all descriptors have subsequently been closed.

Under the stable-image contract, the two original `read_copy` invocations
cannot encounter a new mapping refusal after full preflight. They write into
checked, sequentially borrowed 4,096-byte data subviews at offsets 784 and
4,896. The entry ends each loan before reusing the parent state. Finally it
publishes the inode generations, sizes and inactive execution pin. Unused
bytes remain zero from the checked initial state.

Publication is a sequence of resident stores under exclusive ownership. It
does not provide rollback after a hardware fault or make the graph safe for a
concurrent observer. The caller must not expose the destination until the
entry returns success.

## Reused source and compiler boundary

The new coordinator precedes the complete body of
`src/ext2_readonly.hepta`. The two original profile/export header lines are
replaced by the new module header, and only the original `fn f0` definition is
renamed to `fn ext2_import_probe`. Every original helper and the entire original
entry body are otherwise byte-identical. Qualification must compare this
suffix mechanically with the frozen parser source; a copied newer helper is
not accepted silently.

The full original probe repeats resolution before the private import
preflight resolves the inode position for copying. This repetition retains
the qualified public parser's shape, path and type admission, while keeping
all decisions in native HIA and avoiding a mutable scratch packet or output
scratch region. Neither Python nor assembly selects file blocks, sizes,
errno values or bytes for publication.

The existing locked `link-subviews-compiler` directly compiles the complete
source. Local compile qualification produced identical ELF objects in two
invocations with an empty PATH. Runtime qualification is supplied separately
by the real-image host and virtio guest campaigns; compile success alone is
not evidence that open/read/seek/close executed.

## Runtime qualification

The later [complete pointer-tree increment](ext2-indirect.md) synchronizes this
module with the current parser and reruns both import/owner campaigns against
the new exact source hashes. Those fresh reports are retained in
[the indirect-tree capsule](../validation/native-ext2-indirect-20261211/README.md).
The importer still enforces two 4,096-byte resident inode capacities; the
larger parser mapping range does not enlarge its VFS storage contract.

The [retained host and guest evidence](../validation/native-ext2-vfs-20261211/)
uses fresh ordinary ext2 images created only after the native code is frozen.
The host checks four filesystem geometries across revision 0/1, block sizes
1/2/4 KiB, and inode sizes 128/256. It executes 476 native calls: 184 importer
calls and 292 calls to the original open, read, pread, seek and lifecycle
owners. The 204 expected refusals include oversized files, missing second
files, duplicate inode identity, nonzero initialization targets and ordinary
closed/full descriptor conditions. Complete canonical and output bytes are
compared after every call, with immutable inputs and surrounding guards.
All six native object texts match their repeated compilations, shared
libraries and actual loaded code.

The guest campaign reads six actual 4 MiB virtio disks. PC and Q35 each
execute positive cases at 1 KiB and 4 KiB block sizes, plus a missing-second-file
refusal. The four positive cases each perform 20 operations; the refusal pair
each performs one importer call. These are direct CPL0 calls to the importer
and four unchanged owners. The open/read result is sign-extended from u32;
scalar/lifecycle status and full-width reply values remain distinct.

| Guest observation | Total |
| --- | ---: |
| Import / open / read / seek / lifecycle calls | 10 / 12 / 32 / 8 / 20 |
| Native snapshot calls / completed sector reads | 6 / 49,152 |
| Complete pre/post canonical-state bytes | 1,479,936 |
| Complete pre/post user bytes | 671,744 |
| Complete reply / request-storage bytes | 15,744 / 36,736 |
| Full disk bytes / native snapshot bytes | 25,165,824 / 25,165,824 |

ELF64 and converted ELF32 images bind every native text byte and actual call.
Runtime observations include CR3, paging pages, full physical separation,
register/stack preservation, IF/DF and all operand-root and stack guards.
All 756 qualified guest artifacts are retained and rehashed. These runs
establish no new CPL3 or SYSCALL path; the earlier ext2 ELF execution campaign
remains separate.

Use `make test-native-ext2-vfs-import test-native-ext2-vfs` after reproducing
the unchanged locked compilers. Set `HEPTA_LINK_VIEWS_COMPILER_DIR`,
`HEPTA_LINK_SUBVIEWS_COMPILER_DIR`, `HEPTA_KERNEL_COMPILER_DIR`, `QEMU` and
`QEMU_BINARY` to the qualified local paths. The output variables are
`NATIVE_EXT2_VFS_IMPORT_OUTPUT` and `NATIVE_EXT2_VFS_OUTPUT`; each output
directory must be new. The dedicated native-ext2 workflow reproduces these
compilers and both campaigns alongside the storage and ELF checks.

## Remaining boundaries

The importer does not preserve a general filesystem namespace, ownership,
permissions, metadata, hard-link sharing, timestamps or link counts. The
canonical owner has only two inline 4,096-byte data slots and eight
descriptors/open descriptions. Larger files, ongoing ext2 reads, writable ext2,
block-cache lifetime, mount routing and general VFS operation dispatch need
additional implementation.

The callable owner chain is also distinct from actual process syscall
entry/return. This module adds no process ownership, scheduler exclusion,
faultable user pointer handling, general address spaces or default-kernel
boot integration. A virtio-backed snapshot, canonical import and native VFS
operations may be composed in a dedicated guest while those broader gates
remain open.
