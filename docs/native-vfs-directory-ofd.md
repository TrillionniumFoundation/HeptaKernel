# Directory reads on the canonical open file description

`native_vfs_directory_ofd` resolves a real canonical descriptor and reads an
immutable ext2 directory through the existing single HIA batch coordinator.
The directory position lives in the original open file description (OFD).
An ordinary native `dup` therefore shares it, a separate native open gets its
own position, and closing one descriptor preserves the surviving alias.

## Native interface and ownership

The exported Disjoint-v1 interface is:

```text
native_vfs_directory_ofd(image: readbuf, state: mutbuf, output: mutbuf) -> u64
```

It uses six scalar register words, effects `read,write,trap`, and metadata
contract 1. A nonnegative return is the number of emitted bytes; a negative
return is the unsigned two's-complement representation of a Linux errno.

| State region | Offset | Length | Role |
| --- | ---: | ---: | --- |
| Raw descriptor argument | 0 | 8 | Read as the low 32 bits |
| Raw count argument | 8 | 8 | Read as the low 32 bits |
| Inode-slot 1 directory binding | 16 | 8 | Immutable-image ext2 inode, or zero for a regular file |
| Inode-slot 2 directory binding | 24 | 8 | Immutable-image ext2 inode, or zero for a regular file |
| Reserved prefix | 32 | 32 | Preserved |
| Original canonical FD/OFD/inode owner | 64 | 8,992 | Unchanged layout and original admission rules |
| Original directory batch context | 9,056 | 1,312,896 | Temporary requests, mapped directory, snapshot and emitter state |

The state view must contain exactly **1,321,952 bytes**. The caller supplies
three resident, physically disjoint views. The image remains immutable;
the complete state and output have one exclusive owner for the entire call.
The two inode bindings belong to the kernel's file-operation configuration,
are immutable while those directory OFDs are live, and must refer to the same
image. They are not user-provided pathname or address arguments. No borrowed
view escapes the call.

The original canonical inode slots retain their existing regular-file cache
layout. The new directory binding selects the directory file operation and
does not reinterpret those caches as a directory size or payload. A surrounding
router must prevent the regular-file write/truncate handlers from receiving
directory OFDs. The default router has not yet selected this operation.

## Resolution, publication and errors

The adapter retains the ten original owner admission and word-access helpers
with only private symbol renaming. It validates the entire graph, resolves
the FD's actual OFD, requires read access, resolves its canonical inode slot,
and obtains the directory's ext2 inode from the fixed binding. A closed or
out-of-range FD returns `EBADF`; a live regular-file binding returns `ENOTDIR`.
The count must fit both the supplied output and the original emitter's
signed-32-bit limit. These refusals preserve every state and output byte.

The HIA call writes the selected inode, actual OFD cursor and normalized count
into the original batch context, invokes `native_ext2_dir_emit_batch`, and
publishes that provider's actual returned cursor to the same live OFD. It
increments the OFD generation exactly when the cursor changes. This includes
a negative first-record result after skipping leading deleted entries. A
repeated EOF with the same cursor does not increment the generation. Positive
partial results retain exactly the provider's emitted complete prefix and
last `d_off` cookie.

An exhausted OFD generation (`UINT64_MAX`) is refused with `EOVERFLOW` before
calling the provider or changing any output, including at EOF. This preserves
the canonical owner's no-wrap identity rule. It is an internal resource
boundary rather than a claim that Linux exposes an OFD generation counter.

The old batch context's temporary bytes may change after admission even if
later image or record validation refuses the request. The descriptor graph,
inode caches, mappings and reserved prefix remain unchanged except for the
selected OFD's generation and cursor. Invalid image or record boundaries do
not publish a changed cursor. The compiler, provider sources and original
four-object composition remain unchanged.

## Qualification

The five-object graph uses **9 ABI records and 4 external calls**. The original
native gate admits the same sealed object bytes passed to the linker. Every
byte of all five text sections is checked after applying only the declared
rel32 call operands, and the complete loaded text is checked before calls.
The adapter's two real compiler outputs are identical and contain 14,706 text
bytes. Core, Views and Disjoint use their existing locked compiler profiles.

The host campaign keeps the complete owner in one live guarded allocation
while the original native open, descriptor-install, dup, close and lseek
implementations act on it. Directory calls alternate between duplicated FDs;
separate opens, final close and descriptor/OFD reuse are observed on that same
allocation. An independent object graph and raw-directory oracle compare the
entire state and output after every operation. The image is mapped read-only
and all three logical ends have inaccessible guard pages.

Seven complete directory walks cover the synthetic 1 MiB permuted block tree
and six retained e2fsprogs directory exports. The latter retain their original
debugfs reference data. Four separately compiled wrong implementations test
full-width FD handling, missing generation publication, inverted cursor-change
publication and generation wrap. The whole-root oracle detects all four.

A separate Linux reference performs actual raw `openat`, `dup`, `getdents64`,
`lseek` and `close` calls on one immutable temporary host directory. It observes
shared versus independent cursors, alias survival, rewind, short first-record
failure, low-32-bit count handling, `EBADF` and `ENOTDIR`. Its host filesystem's
order, inode numbers and cookies are compared only within that same live
directory. They are not substituted for the retained ext2 image's bytes.

The retained campaign records and exact per-round counts are in
[`validation/native-vfs-directory-ofd-20261222`](../validation/native-vfs-directory-ofd-20261222/README.md).
All complete input, expected and observed buffers are content-addressed and
compressed without dropping bytes. Saved verification rereads those buffers,
regenerates their independent directory expectations, rechecks source
snapshots and rebinds the native text. It performs no new native call.

## Reproduction and remaining integration

```sh
python3 -I -S -B tests/test_vfs_directory_ofd.py \
  --core-compiler /qualified/core/native-compiler \
  --views-compiler-dir /qualified/views \
  --disjoint-compiler-dir /qualified/disjoint \
  --output build/vfs-directory-ofd

python3 -I -S -B tests/test_vfs_directory_ofd.py \
  --verify-only build/vfs-directory-ofd/report.json

python3 -I -S -B tests/test_vfs_directory_ofd_controls.py \
  --build-report build/vfs-directory-ofd/build/report.json \
  --output build/vfs-directory-ofd-controls
```

The explicit Make entrypoints are in `tools/vfs_directory_ofd.mk`. A valid
existing build can be reused with `--build-report`; its original source,
compiler, object, admission and complete linked/loaded text checks still run.
Every execution output directory must be fresh.

This closes shared directory position ownership at the resident file-operation
boundary. Default syscall 217, directory pathname opening, typed routing for
other file operations, faultable user copying, privileged workspace allocation,
SMP locking and general Linux directory behavior still require integration.
The batch remains bounded to 64 records, a 1 MiB immutable directory and the
original complete-directory structural preflight. Existing regular-file
`SEEK_SET`/`SEEK_CUR` can set or rewind the byte cursor in this host composition;
directory `SEEK_END` and arbitrary-cookie revalidation require directory-specific
semantics. Full Linux acceptance remains HOLD.
