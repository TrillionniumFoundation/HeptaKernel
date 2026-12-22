# Typed directory FD ownership over the existing canonical graph

This additive HIA component connects an explicitly opened ext2 directory to the
existing descriptor and open-file-description (OFD) lifetime machinery. The
canonical state remains exactly 8,992 bytes. External filesystem inode numbers
and directory types live in a separate typed binding table; they never replace
the two canonical inode identifiers or use their reserved fields.

The component exposes three ordinary borrowed-view entries:
`native_ext2_dir_fd_init`, `native_ext2_dir_fd_open`, and
`native_ext2_dir_fd_dispatch`. Each receives `image:readbuf`,
`context:mutbuf`, and `output:mutbuf`, and returns a u64 value or a
two's-complement negative errno. This candidate does not replace the default
syscall dispatcher. Its output is a directly admitted resident buffer, without
faultable user-copy behavior.

## Lifetime boundary

The caller must transfer exclusive ownership of the canonical graph to the
new owner at initialization and route all later state changes through it.
The ext2 image must remain the same immutable mounted image during every
directory binding's lifetime. These are lifetime preconditions.

Initialization requires a zero owner header, zero typed rows and a zero
canonical mirror. It validates the complete original graph and explicitly
adopts existing live OFDs as regular files. A second initialization is refused;
it cannot turn a live directory binding into a regular binding.

Each later call validates the original graph, compares all 8,992 canonical
bytes against the last published mirror, and checks every typed row. The
mirror rejects a currently observable mismatch. Equality does not establish
that no other code ran, and does not detect every ABA history that restores
the same bytes. Default-runtime integration must enforce exclusive ownership
outside this component; this candidate does not infer that history from a
byte comparison.

## Layout

All numbers stored in context are little-endian u64 unless stated otherwise.

| Context region | Offset | Bytes | Meaning |
| --- | ---: | ---: | --- |
| Saved-register request | 0 | 128 | Existing request representation |
| Owner header | 128 | 64 | Magic `DIROFD01`, version 1, six zero words |
| Typed OFD rows | 192 | 512 | Eight rows of 64 bytes |
| Original canonical graph | 704 | 8,992 | Unchanged FD/flags/OFD/inode ABI |
| Canonical mirror | 9,696 | 8,992 | Last published complete graph |
| Original helper reply | 18,688 | 96 | Private scratch |
| Unused scratch | 18,784 | 416 | Preserved |
| Staged output | 19,200 | 4,096 | Private output transaction |
| Original coordinator context | 23,296 | 1,312,896 | Original ext2 pipeline scratch/control |

The complete context is 1,336,192 bytes. The caller output is exactly 4,096
bytes. The authoritative owner regions are the header, typed rows, canonical
graph and mirror. Request bytes and image bytes are preserved. A refused call
can still have changed private working bytes after its initial admission.

A typed row belongs to the same zero-based OFD slot as its canonical object
ID minus one. Its eight words are
`(kind, generation, carrier, ext2_inode, directory_size, 0, 0, 0)`.
Kind 0 is vacant and requires all 64 row bytes to be zero. Kind 1 is a regular
OFD; generation and carrier match the canonical row and the remaining payload
is zero. Kind 2 is a directory. Its current generation matches the canonical
OFD, its canonical carrier is inode 1, its access mode is read-only, and its
status flags are zero. The external inode and validated directory size are
stored only in this row.

Carrier inode 1 is an internal compatibility handle for the existing graph.
Its regular payload is not directory data or directory metadata. A regular
OFD and a directory OFD can carry that same canonical inode value while
remaining different OFDs with different typed bindings. Operations dispatch
on the typed OFD. They do not infer a directory's meaning from carrier bytes.

## Opening and descriptor operations

The open entry takes a previously selected ext2 inode at request offset 24
and flags at offset 32. It is an internal directory-open operation, not a
pathname implementation of openat. It supports read-only flags,
`O_DIRECTORY`, and `O_CLOEXEC`. It uses the original lowest-free FD/OFD
allocation helper, runs the unchanged complete ext2 directory linearizer,
and publishes a read-only carrier through the original open helper. The
actual positive linearizer result supplies the directory size. It preserves
both canonical inode payloads.

The dispatch entry reads the full syscall number at offset 0 and the low
32 bits of fd at offset 24. It deliberately leaves architectural syscall
number normalization to its outer caller.

| Number | Behavior |
| --- | --- |
| 3, close | Original close/refcount/final-reclamation behavior |
| 32, dup | Original lowest-free duplication; shared OFD cursor |
| 33, dup2 | Original no-op, replacement and reference behavior |
| 292, dup3 | Original flags and error precedence |
| 8, lseek | Regular OFDs use the original dense seek implementation; directory OFDs support SET(0) and CUR(0) |
| 217, getdents64 | Directory OFDs call the original ext2 coordinator; regular OFDs return ENOTDIR |
| 72, fcntl | Only F_GETFD is admitted through the original helper |
| 0, 17, 19 | A directory returns EISDIR |
| 1, 18, 20 | A read-only directory returns EBADF |
| 77, ftruncate | A read-only directory returns EINVAL |
| 5, fstat | EOPNOTSUPP; carrier metadata is never substituted |

Other commands in this bounded interface return an explicit refusal. Regular
read/write/truncate are also outside this candidate router. Unimplemented
operations do not fall through to a legacy regular-file path. Directory
lseek accepts exactly offset zero with low32 SEEK_SET or SEEK_CUR; other
directory seeks return EOPNOTSUPP without a position change. In particular,
this does not claim to implement Linux's arbitrary directory seek and
revalidation-cookie behavior.

After an admitted original lifecycle operation, every live typed row refreshes
its actual OFD generation and carrier. Every now-vacant OFD has its entire
typed row cleared. The owner then copies the complete canonical graph into
the mirror. Replacing a directory alias with a regular OFD therefore follows
the source OFD's type; replacing the final alias also clears the old directory
binding. A later directory allocation gets the newly advanced canonical
generation, not the old binding.

## Enumeration transaction

getdents64 uses low32 count from request offset 40 and requires count no
greater than 4,096. The output root supplies the already admitted destination;
the raw pointer register is not dereferenced. After a typed directory lookup,
the owner supplies the external inode, the shared canonical OFD cursor and
capacity to the unchanged `native_ext2_dir_emit_batch`.

The owner first copies the complete caller output to private staging. It
calls the coordinator with that staged output and reads the coordinator's
actual cursor afterward. Cursor publication is independent of the sign of
the return value:

- A positive prefix commits the actual returned cookie.
- EOF can return zero while advancing over trailing tombstones.
- A first-record name/capacity error can be negative while advancing over
  leading tombstones.
- Mapping, structural and invalid-cursor refusals preserve the coordinator
  cursor under its original contract.

A changed cursor requires room to increment the canonical OFD generation.
If the generation is UINT64_MAX, the owner returns EOVERFLOW and leaves
canonical state, typed rows, mirror and caller output unchanged. Private
coordinator and staged bytes can already differ. An unchanged position does
not consume a generation and remains valid at the terminal value.

Once the position transaction is admitted, the staged output is copied back.
This preserves the original emitter's padding and untouched suffix bytes and
prevents a generation-overflow refusal from exposing emitted records without
their corresponding position. The transaction assumes exclusive fault-free
resident access; it is not a hardware-atomic publication protocol.

## Complete reuse and source binding

The author pins complete source bytes for four original adapters:

- `src/x86_vfs_open_syscalls.hepta`
- `src/x86_vfs_lifecycle_syscalls.hepta`
- `src/x86_vfs_replace_syscalls.hepta`
- `src/x86_vfs_dense_seek_syscalls.hepta`

It computes the complete transitive helper closure for the selected entries.
All 92 retained functions are changed only by adding a `dfo_` name prefix,
including their internal call targets. The complete inverse of every
function must reproduce its original body byte for byte. The new owner
adds 20 functions, giving 112 functions in the current source. It imports
only the original directory linearizer and coordinator.

The qualified ordinary object graph is intended to contain five objects:
owner, coordinator, linearizer, snapshot converter and Linux dirent emitter.
It has three owner exports and two owner import edges in addition to the
coordinator's original three edges. A native qualification must check the
actual ELF metadata, complete text and relocations rather than infer them
from this source inventory.

The machine-readable contract is
`compatibility/native-ext2-dir-fd-owner-abi.json`. The author is
`tools/author_ext2_dir_fd_owner.py`. Reproduce or verify its complete source
and inverse ledger with:

```sh
python3 -I -S -B tools/author_ext2_dir_fd_owner.py --write --manifest build/dir-fd-author.json
python3 -I -S -B tools/author_ext2_dir_fd_owner.py --manifest build/dir-fd-author-check.json
```

Source generation and inverse checks do not count as native calls,
compiler qualification or guest execution. Separate native and saved
verification evidence must retain the actual generated objects, tool/source
identities, full state/output observations and refusal controls.

## Remaining acceptance boundaries

The original bounded mapper/coordinator limits remain: immutable supported
ext2 images, directories at most 1 MiB, and at most 64 records per coordinator
call. This owner additionally bounds resident output to one 4 KiB page.
It does not supply pathname resolution, arbitrary directory seek, directory
stat metadata, general regular-file I/O, faultable user copy, signals, SMP,
or the outer kernel lifecycle that enforces its ownership precondition.

The repository's locked Linux directory source shows a dedicated directory
seek path and iterator position handling:
`tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c`.
The locked getdents source is
`tests/linux_reference/dirent64_locked/fs/readdir.c`.
Those references motivate the type boundary and cookie distinction; the
source checks here do not execute Linux.

Default-runtime integration and full Linux acceptance remain HOLD until
their separate gates are satisfied. This increment provides an explicit
typed lifetime seam and a bounded descriptor-based route to the existing
native enumeration pipeline.
