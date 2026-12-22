# Native ext2 directory snapshots

`native_ext2_dir_snapshot` converts a complete, immutable resident ext2
directory payload into the slot ABI consumed by `native_linux_dirent64_batch`.
It validates the entire directory before writing. This component supplies
record conversion, not block mapping, inode allocation, FD/OFD state, usercopy,
locking, a mounted filesystem, or a complete getdents64 syscall. Default
integration is false and full Linux acceptance remains HOLD.

## Contract

The [ABI](../compatibility/native-ext2-dir-snapshot-abi.json) defines three
disjoint resident borrowed views: directory:readbuf, request:mutbuf and
output:mutbuf. The ordinary Link-views object uses six scalar register words,
effect mask 14, contract 1, one export and no imports/external calls.

The request is exactly 48 little-endian bytes:

| Offset | u64 field | Constraint |
| --- | --- | --- |
| 0 | block_bytes | 1024, 2048 or 4096 |
| 8 | cursor | Valid record boundary, including tombstones or EOF |
| 16 | inode_limit | 1 through UINT32_MAX |
| 24 | filetype_feature | 0 or 1 |
| 32 | capacity | 1 through 64 slots |
| 40 | outcount | Ignored on input; returned count on success |

The directory is nonempty, block aligned and at most 1 MiB. Output length must
be exactly capacity times 4128. Shape/field errors return -EINVAL.
Every record is checked for rec_len >= 12, four-byte alignment, enough room
for its name, no block crossing, inode <= inode_limit and complete payload
coverage. Structural errors return -EIO. After complete structural validation,
an in-range cursor inside a record returns -EINVAL. A corrupt tail therefore
refuses the whole snapshot even when earlier entries would fill capacity.
That resident snapshot contract is stronger than Linux's per-page iteration;
it does not claim that Linux readdir rolls back an already emitted prefix.

Errors leave both mutable views unchanged. Successful calls return 0 through
capacity, update only request[8:16] and request[40:48], and write emitted slots.
A zero success still advances cursor to EOF and clears outcount. This differs
from the downstream emitter's nonpositive-result contract.

inode 0 entries are validated and skipped. Each emitted slot has the existing
dirent64 layout: u64 inode at 0, u64 next_cookie at 8, u32 name length at 16,
u32 type at 20, eight zero reserved bytes at 24, and name bytes plus NUL at 32.
Unused slot bytes and unused slots keep their original contents.

next_cookie is the byte position of the next live record in the complete
linear payload, possibly beyond this batch, or directory EOF. It skips
tombstones across block boundaries. On success cursor similarly identifies
the next unreturned live record or EOF. Filetype-disabled and raw types >= 8
map to DT_UNKNOWN; raw 0..7 map to [0,8,4,2,6,1,12,10].

Names are one-byte-length ext2 names, 0..255 bytes. This stage preserves zero
length, slash, embedded NUL and non-UTF-8 bytes. The downstream emitter performs
Linux name validation. Ownership is exclusive and fault-free throughout both
calls; no hardware-atomic publication or combined OFD transaction is promised.

## Source and independent fixtures

The source lock binds four full upstream files at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
[ext2/dir.c](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/dir.c),
[ext2/ext2.h](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/ext2.h),
[fs_dirent.c](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/fs_dirent.c)
and the matching fs_dirent.h. These references retain their upstream licenses.
This validation did not execute that Linux source.

The fixture archive retains six real e2fsprogs exports: root and lost+found
for each supported block size. Its original 28 commands, raw debugfs listings,
superblocks, payloads, image identities and original process streams
are kept without rewriting origin paths. Full filesystem images are omitted
from this snapshot fixture archive. These are unmounted image exports,
not mounted Linux ext2 syscall observations.

## Actual native validation

The fresh campaign and independent saved replay each performed:

| Operation | Calls per round |
| --- | ---: |
| Correct snapshot HIA | 816 |
| Downstream dirent64 HIA | 316 |
| Compiled wrong snapshot implementations | 3 |
| Original native ABI gate | 5 |
| Guest executions | 0 |

780 deterministic snapshot cases cover shape/error precedence, every raw type
byte with feature on/off, names, cursor boundaries, inode limits, tombstones,
block crossing and corrupt tails. Three actual 1 MiB calls use the first
cursor, last record and EOF, returning 64, 1 and 0. No new random cases were
added. Three real compiled mutants remove block containment, change unknown
type mapping, or lose the next-live cookie; the whole-buffer oracle detects
all three.

The other 36 snapshot calls and 232 downstream calls drain all six real
directories, retaining each snapshot until the emitter consumes it. All
249 live records match the independent debugfs inode/name/type sequence
and expected next-live cookies. The remaining 84 downstream calls compose
synthetic snapshot results. Every composed input comes from actual native
snapshot output, not from Python packing a replacement.

The fresh campaign compiled snapshot twice, the unchanged emitter twice,
three mutants twice each, and the original Core gate once: 11 compiler
invocations. Saved replay made zero new compiler invocations and re-executed
all retained calls, including controls. It is an execution/readback claim,
not a theorem authenticating arbitrary maliciously authored reports.
Complete object text is bound to linked and loaded memory. Views are
guarded with PROT_NONE ends, read-only input and complete-buffer canaries.

Earlier compiler diagnosis is separate: two smoke attempts, ten syntax
isolations and fourteen diagnostic attempts, totaling 26 (six exit 0,
twenty exit 2), with zero native-function calls. Their original records remain
in the evidence package. They are not included in the 11 fresh compilations.

## Reproduce

Use qualified Core/Views tools and fresh output directories:

```sh
python3 -I -S -B tests/test_ext2_dir_snapshot.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /absolute/views --output /absolute/fresh/native

python3 -I -S -B tests/test_ext2_dir_snapshot.py \
  --verify-only /absolute/fresh/native/report.json \
  --output /absolute/fresh/saved
```

Saved replay rejects compiler overrides. The existing dirent64 record-control
suite is reused unchanged; no duplicate wrapper is introduced. Standalone
targets are provided by [ext2_dir_snapshot.mk](../tools/ext2_dir_snapshot.mk).
