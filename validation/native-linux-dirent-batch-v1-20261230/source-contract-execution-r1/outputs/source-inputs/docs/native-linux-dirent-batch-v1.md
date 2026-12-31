# LP64 legacy getdents batch emitter — source candidate

This package prepares a new bounded HIA leaf, **native_linux_dirent_batch_v1**,
for the native x86-64 LP64 **legacy getdents record format**. It is separate
from the existing native_linux_dirent64_batch. Every new file is a source
candidate. No candidate import, Python test, HIA interpretation, compiler,
decoder, native call, C oracle, host syscall reference or guest was run
during author preparation. Default routing is unchanged; full Linux
acceptance remains **HOLD**.

The candidate was prepared from main
5366966034d77f2ce676b0b8e3f36953b44cadc4, whose
compatibility/coverage.json blob
4f019de9493d09232a9ec92bbfab221e8288d218 lists syscall 78 as
NOT_IMPLEMENTED. That declaration was only a starting point. The actual
current emitter writes the different dirent64 layout; the inspected
unified-router/frame-metadata branches contain no legacy getdents selector.
This package closes the record-emission source gap only.

## Exact source derivation

The complete provider is src/linux_dirent64_batch.hepta,
Git blob 7766cedb71ca87e49752e8d6c36b0c55ddcb9731:
15,405 bytes, SHA-256
6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c.
Its immutable interface is
compatibility/native-linux-dirent64-batch-abi.json,
blob 1ad6b02a70bd3a158856ff5f3f6178e29e1fb677.

The new src/linux_dirent_batch_v1.hepta is
15,466 bytes, blob 69c1b10148a538135c0caf4e2d0c80e302393250,
SHA-256
67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731.
Its transformation has three explicit parts:

1. Rename the public export and the private dirent64_ helper namespace.
2. Change output name offset 19 to 18.
3. Replace fixed type offset 18 with record_length minus 1.

The third part uses one new subtraction value. It is guarded by the
unchanged positive record-length and whole-record fit checks. Reversing
these two layout edits and symbol renaming recovers **every byte** of the
complete provider, including shape, name, fit, prefix, error, cursor and
cookie paths. The old source is not modified. There are six source
functions, one public export and no external imports. These are source
declarations, not decoded new-object observations.

tools/author_linux_dirent_batch_v1.py performs the exact text derivation
and full inverse. Its generate(root), inverse(text), source_paths(root),
verify_inputs(root) and check(root) are pure file/text helpers.
--emit prints source; --check reads and checks it. It contains no compiler,
HIA interpreter, native loader, subprocess or source writer.

## Linux originals and the actual difference

The original definitions are pinned to Linux stable v7.3.10,
gregkh/linux at ea5adf2e9e933a41805de530979d773340ee0cc0.
The complete fs/readdir.c blob is
f2288841337ad10eea121f64db86109aff1ca104. The existing dirent64 source
lock records the same bytes at the project's v7.3.4 baseline.

The [new source lock](../compatibility/native-linux-dirent-batch-v1-linux-source-lock.json)
contains exact maps for dirent_size, verify_dirent_name,
struct linux_dirent, filldir, getdents, dir_context, FILLDIR_FLAG_NOINTR,
S_DT_MASK, S_IFMT, PATH_MAX and the syscall-table entry. It reuses seven
complete originals at their existing tests/linux_reference/dirent64_locked/
paths. Two newly retained complete headers under
tests/linux_reference/dirent_batch_v1_locked/ make the target explicit:

- arch/x86/include/uapi/asm/bitsperlong.h,
  blob 5d72c84588388793d0d54a21b8252c48af3347d6.
- include/uapi/asm-generic/bitsperlong.h,
  blob fadb3f857f2855db40dca88333d977e6a51b4c11.

The x86 header selects a 64-bit long when __x86_64__ is defined and
__ILP32__ is not. This is the defined target ABI domain, not an executed
sizeof probe. All nine original files, 167,061 bytes in total, retain their
complete text and SPDX notices. Eleven source regions are byte-mapped and
hashed. This collection is **not** a compilable whole-syscall C TU:
kernel usercopy, signals, credentials and the kernel execution environment
are not supplied. No original-C oracle is claimed.

| Field | Existing dirent64 | New LP64 legacy dirent |
| --- | ---: | ---: |
| Inode | u64 at 0 | unsigned long, 64 bits, at 0 |
| Next cookie | 64-bit field at 8 | unsigned long, 64 bits, at 8 |
| Record length | u16 at 16 | u16 at 16 |
| Name | 19 | 18 |
| Type | 18 | final byte of the record |
| Length | align(name length + 20, 8) | align(name length + 20, 8) |

Equal lengths do not make these formats interchangeable. For a one-byte
name, the new format has the name at 18, NUL at 19, preserved padding at
20–22 and type at 23. A four-byte name has NUL at 22 and type at 23, with
no padding between them. Type is the low four bits of the original u32 flags.

Linux's possible inode-narrowing EOVERFLOW applies when unsigned long is
narrower than u64. It is unreachable in this LP64 leaf. Every inode bit
and cookie bit is retained, including bit63 and all ones. No cookie sign,
generation, ordering or monotonicity requirement is added.

The component reads the name-length wire field as u32, rejects zero and
every value at least4096 before record arithmetic, and admits arbitrary
bytes including embedded NUL. Slash scanning includes bytes after NUL.
Malformed raw u32 values are **component validation fixtures**, not C
callback invocations. The original filldir computes namlen+2 before
verify_dirent_name; a positive signed-int value near INT_MAX may already
overflow there. This package does not claim an original-C comparison for
such inputs and does not execute that C path.

Primary upstream sources are
[readdir.c](https://github.com/gregkh/linux/blob/ea5adf2e9e933a41805de530979d773340ee0cc0/fs/readdir.c),
[fs_dirent.h](https://github.com/gregkh/linux/blob/ea5adf2e9e933a41805de530979d773340ee0cc0/include/linux/fs_dirent.h)
and the
[x86 word-size header](https://github.com/gregkh/linux/blob/ea5adf2e9e933a41805de530979d773340ee0cc0/arch/x86/include/uapi/asm/bitsperlong.h).

## Interface, admission and finite-width bounds

The unchanged borrowed-view shape is:

| Argument | View | Size |
| --- | --- | --- |
| snapshot | readbuf | exactly entry_count × 4128 |
| request | mutbuf | exactly32 bytes |
| output | mutbuf | at least the requested capacity |

The public physical ABI uses six scalar words: pointer and length for
each view. Result is the complete u64 representation of a byte count or
negative Linux errno. Effects are read/write/trap, mask14, contract1.
The caller supplies three disjoint, resident views; keeps the snapshot
stable; and serializes request/output access. No alignment beyond mapped
byte access is required. This is not a fault-recovery or concurrent
publication interface.

The request has four little-endian u64 words: entry count at0, next entry
at8, opaque position cookie at16, and capacity at24. Count is0–64, cursor
is0–count, and capacity is0–INT_MAX and at most output length. The INT_MAX
capacity restriction is the inherited **component domain**, not a claim
that the raw getdents syscall count argument is a64-bit field or that all
u32 syscall counts have been implemented.

Each immutable slot has inode at0 (8 bytes), next cookie at8 (8 bytes),
name length at16 (4 bytes), type flags at20 (4 bytes), ignored reserved
bytes24–31, and name storage at32 (4096 bytes). Only the indicated name
bytes are examined; reserved and unused-name storage is unchanged.

Admission and publication occur in this order:

1. Exact32 request length before request payload reads.
2. Decode all four request words; reject count, cursor or capacity bounds.
3. Require exact snapshot extent and enough output length.
4. If cursor equals count, return0 without reading any slot.
5. Read and validate the next name length and scan the full indicated name
   for slash, even if capacity is zero.
6. Test whole-record fit. Only then read that row's inode/cookie/type and
   publish a complete record.
7. After a nonempty emitted prefix, commit the new index and last emitted
   next-cookie to request[8:24]. Count and capacity remain unchanged.

Wrong component shape returns full-width -EINVAL. A first invalid name
returns -EIO. A first valid record that cannot fit returns -EINVAL. An
exhausted snapshot returns0. All these nonpositive results preserve the
entire request and output. Once at least one complete record was emitted,
a later bad name or lack of capacity returns the positive prefix byte
count and commits only that prefix's progress.

The supplied snapshot cookies must represent the iterator's actual next
positions. They are not invented from record sizes. The local
next-entry/cookie commit does **not** prove filesystem f_pos rollback.
In particular, a real iterator can advance before a failed or invalid
next entry; this batch contract retains the existing explicit snapshot
boundary. No pending-signal handling, FILLDIR_FLAG_NOINTR scheduling,
usercopy EFAULT side effects, FD lookup or namespace iteration is added.

The unchanged checks establish the arithmetic bounds before each
potential wrap:

- Count ×4128 is at most264,192.
- A valid name length is1–4095, so name length plus27 cannot overflow.
- Record length is24–4120 and fits u16 without narrowing loss.
- At most64 complete records emit at most263,680 bytes.
- At every iteration, written≤capacity, so capacity−written cannot
  underflow.
- The final type position is record_start+record_length−1. Its subtraction
  is safe because every admitted record is at least24 bytes; the addition
  stays within the previously checked whole record.
- The name terminator precedes the final type byte. Intervening padding
  and every unfilled output byte remain untouched.

These are source-domain arguments. Machine frame sizes, generated bounds
checks and actual protected-memory behavior still require future
independently reviewed native qualification.

## Independent expected data and pure contracts

tests/linux_dirent_batch_v1_cases.py defines **48 ordinary hand vectors**
and **five retained-state steps** over one continuing allocation. Each
expected return is explicit. Expected owners are formed from literal
record lengths, final type values and byte patches, never by model().
The whole snapshot/request/output owner, including unaligned prefixes
and suffix canaries, is retained on both sides.

The separate integer/struct model reads only roots, view geometry and
the entry identity. It does not consume any expected field. Its logical
read/write lists describe the Python model only; they are not measured
HIA or hardware accesses. Fixture canaries are ordinary byte data, not a
claim of PROT_NONE or hardware page protection.

The cases include empty and exhausted snapshots; exact/short/long shapes;
count/cursor/capacity high bits; all-bit inode/cookies; nonmonotonic cookies;
embedded NUL and non-UTF-8 names; slash beyond NUL; invalid raw name lengths;
all32 type bits; both record-alignment boundaries; padding preservation;
positive prefixes before capacity and name failures; and the maximum
64 ×4095-byte-name input with263,680 emitted bytes.

The retained sequence returns24,24,-EINVAL,32,0. Only the fourth call has
a caller update: capacity changes from24 to32. A future actual observer
must carry the previous **observed** owner forward and apply that one
declared update. It must never replace actual allocation bytes with the
fixture's expected roots.

tests/test_linux_dirent_batch_v1_source.py contains **24 prepared unittest
methods**. It checks all19 source inputs, the complete provider inverse,
the nine complete Linux originals and eleven maps, exact ABI, literal
golden output bytes, all48 model comparisons, five retained transitions,
full-owner preservation and strict numeric types. It also proves that
poisoning expected fields cannot affect the model result. It imports only
the new pure author/model plus the standard library; it invokes no HIA
interpreter and no old suite.

The catalog plan's53 comparisons mean53 distinct hand fixtures. They are
not an observed execution count or a promise about the number of repeated
model calls inside the24 methods. All prepared tests remain unexecuted
at source freeze.

## Review and later file-only entry points

There are nine new canonical paths and ten unchanged existing inputs,
19 files in the complete inventory. The reviewable manifest binds their
Git blobs, byte lengths and SHA-256 identities. The new author binds
16 fixed dependencies; its complete inventory adds itself, the contract
and this document. Independent review and first execution belong to root.

After that review, these are the pure-file entry points; neither command
was executed during preparation:

    python3 -I -S -B tools/author_linux_dirent_batch_v1.py --check
    python3 -I -S -B tests/test_linux_dirent_batch_v1_source.py

A source-contract PASS would establish only file/derivation/model checks.
It would not qualify generated machine code. Compiler/decoder/native
transport, protected pages, saved native observations and syscall 78
default routing are separate future obligations. The current poll/ppoll
stack work and all stopped streams are untouched.
