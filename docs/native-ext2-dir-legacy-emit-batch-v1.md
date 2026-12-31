# Resident ext2 legacy directory batch coordinator

## Status and source identities

This package prepares `native_ext2_dir_legacy_emit_batch_v1`, a resident
composition of the existing ext2 linearizer, snapshot and LP64 legacy
`linux_dirent` emitter. At this source freeze, the new coordinator, model
and contracts are **PREPARED_UNEXECUTED**. No compiler, decoder, HIA, native
target or guest result is supplied.

Core publication `e2f50c014c3d6db03d45c36adbca18cb7b23cc18` preserves all
three files below. The unchanged core closure is 31 files / 423,053 bytes.
The 35-input closure adds model, hand vectors, source contract and this
document, with all identities recorded in its manifest.

| Source | Git blob |
| --- | --- |
| [HIA](../src/ext2_dir_legacy_emit_batch_v1.hepta) | `9ba84bafcded1a8f1b52012e73873b9e322e8305` |
| [ABI](../compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json) | `f805fb2a1df7f6d749b2f48488fb409234429027` |
| [Author](../tools/author_ext2_dir_legacy_emit_batch_v1.py) | `bac7d6bc5f9df022a20d6023ad0641bedc422a2e` |

Core, hand vectors and this document share an author. This is author
documentation, not an independent review.

## ABI, providers and ownership

The [ABI](../compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json)
declares profile `hepta.hia.program.disjoint.v1`, parameter codes
`[6, 7, 7]`, six physical words, effect mask 14 and metadata contract 1:

```text
native_ext2_dir_legacy_emit_batch_v1(
    image: readbuf, context: mutbuf, output: mutbuf
) -> u64
```

Each view contributes an address and a length. Image must remain immutable
throughout the call; context and output require exclusive mutable ownership.
All three views must be externally disjoint. Caller transport enforces
this precondition; no view is retained or returned.

The coordinator invokes
[`native_ext2_dir_linear`](../src/ext2_dir_linear.hepta), then
[`native_ext2_dir_snapshot`](../src/ext2_dir_snapshot.hepta), and, if live
entries exist, [`native_linux_dirent_batch_v1`](../src/linux_dirent_batch_v1.hepta).
Their complete identities are pinned in the core ABI and manifest.

## Context and result

Context is exactly **1,312,896 bytes**. Control words are full
little-endian u64 values; offsets are relative to the context start.

| Offset | Bytes | Purpose |
| ---: | ---: | --- |
| 0 | 8 | Directory inode |
| 8 | 8 | Public cursor |
| 16 | 8 | Output capacity |
| 24 | 8 | Reserved; preserved |
| 32 | 8 | Linearizer request scratch |
| 40 | 48 | Snapshot request scratch |
| 88 | 32 | Emitter request scratch |
| 120 | 8 | Unused padding; preserved |
| 128 | 1,048,576 | Linear directory scratch |
| 1,048,704 | 264,192 | 64 snapshot slots, 4,128 bytes each |

Capacity is bounded by `INT_MAX` (2,147,483,647) and output length.
It is not reduced to a syscall low word. The original linearizer's broader
profile admits supported complete ext2 images and allocated directory
inodes with a nonempty aligned payload of at most 1 MiB.

Returns preserve full u64 counts or errnos: EINVAL is
`18446744073709551594`, EIO `18446744073709551611`.
Ext2 names have at most 255 bytes, records at most 280, and a 64-record
return at most 17,920 bytes.

Only the public cursor may change among the four public control words.
Image, inode, capacity, reserved word and padding remain exact. Scratch
may change before a later refusal: request words, directory copies and
populated slots are not rolled back. Unused slots and unwritten scratch
remain part of the returned owner. The
[ABI](../compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json)
specifies these mutation and finite-width boundaries.

## Validation and cursor commits

Exact context shape is checked before payload reads, then capacity before
image processing. Original image/inode/block-map preflight, full directory
record preflight, cursor validation and bounded snapshot ordering remain.
Zero capacity still reaches these validations. For each live record,
name validation precedes record-capacity refusal.

| Outcome | Public cursor and output |
| --- | --- |
| Bad shape or capacity | EINVAL; context and output unchanged |
| Mapping or structural refusal | Original error; public cursor unchanged, scratch may differ |
| First live name or capacity refusal | Negative result; cursor becomes first live offset after tombstones; output unchanged |
| Complete records followed by name/capacity refusal | Positive byte prefix; cursor is the last emitted record's next-live cookie |
| No live remainder | Zero; cursor becomes snapshot EOF, including tombstones; emitter skipped, output unchanged |
| 64-slot limit | At most 64 records; last cookie can identify a live entry beyond the batch |

The snapshot cursor can exceed the committed prefix cursor. In the
[hand vectors](../tests/ext2_dir_legacy_emit_batch_v1_hand_vectors.json),
live entries at 12 and 36 precede EOF 1024. Capacity 24 returns one
24-byte record and cursor 36 although the snapshot cursor is 1024.
Capacity 0 or 23 returns EINVAL and cursor 12. An empty live remainder
returns zero and EOF even with capacity zero.

Full preflight can reject a later malformed record before any output.
This component does not reproduce Linux's per-page partial success on
later corruption or establish a complete filesystem `f_pos` transaction.

## LP64 legacy record layout

The [legacy ABI](../compatibility/native-linux-dirent-batch-v1-abi.json)
defines these bytes; matching record lengths alone do not imply dirent64
compatibility.

| Field | Offset or rule |
| --- | --- |
| Inode | 0, eight bytes |
| Next cookie | 8, eight bytes |
| Record length | 16, two bytes; `align8(name_length + 20)` |
| Raw name | **18** |
| NUL | `18 + name_length` |
| Type | **`record_length - 1`**, masked with 15 |

Alignment padding and the output suffix are preserved; zero/negative
returns preserve all output. Empty names and any slash across the raw
length are rejected. Embedded NUL does not stop validation and is retained
in valid names. Ext2 types 0..7 map to `0, 8, 4, 2, 6, 1, 12, 10`;
disabled or unknown types map to zero. Existing nr217/name19/type18
routing remains outside this coordinator.

## Prepared verification domain

The [model](../tests/ext2_dir_legacy_emit_batch_v1_cases.py) computes
complete owners from authored disk bytes. Its selected profile is a
**64 KiB image, 1 KiB blocks, 32 inodes, one group and at most 12 direct
directory blocks**. Bitmap blocks are 3 and 4; inode tables occupy 5..8.
Directory data uses a fixed noncontiguous block order. This profile is
narrower than the unchanged HIA provider. Other otherwise legal geometry
outside it raises a model-domain `ValueError`, not an invented HIA errno.
The constructor supplies no mount or fsck proof.

Prepared data comprises **57 ordinary definitions**, a **five-step retained
session**, and **16 hand vectors** (14 ordinary and a two-step history).
The [31 source contract methods](../tests/test_ext2_dir_legacy_emit_batch_v1_source.py)
cover literal bytes, full owners, scratch, precedence, widths and rejected
owner resets. These definition counts are not observed or additive native
call totals; actual model-call counts remain uncounted.

| Retained step | Capacity | Expected result | Cursor |
| ---: | ---: | --- | ---: |
| 0 | 0 | EINVAL | 12 |
| 1 | 24 | 24 bytes | 36 |
| 2 | 0 | EINVAL | 36 |
| 3 | 24 | 24 bytes | 1024 |
| 4 | 0 | Zero, EOF | 1024 |

Between steps only context[16:24], the eight-byte capacity, may receive
the recorded caller edit. Carry the complete returned context and output,
including stale slots and prior output, with the same immutable image.
The source contracts use synthetic model results. A future native consumer
must carry actual returned owners and must not replace them with model
state. No HIA interpreter or prior qualification is invoked by this suite.

## Original-source provenance

The source derives from
[`src/ext2_dir_emit_batch.hepta`](../src/ext2_dir_emit_batch.hepta),
blob `05dd93deb65db593b0135cf53e41dc2eb0f28ba3`. All 263 lines retain
their order, constants, instructions and loan intervals. The 36 changed
lines contain only public renaming (2), private `edc_` to `eldc1_`
renaming (32), and imported/called emitter renaming (2). The author checks
the exact inverse, complete source pins and ABI.

The [legacy Linux lock](../compatibility/native-linux-dirent-batch-v1-linux-source-lock.json)
retains `gregkh/linux@ea5adf2e9e933a41805de530979d773340ee0cc0`
(v7.3.10), including
[`fs/readdir.c`](../tests/linux_reference/dirent64_locked/fs/readdir.c),
blob `f2288841337ad10eea121f64db86109aff1ca104`.
The [snapshot lock](../compatibility/native-ext2-dir-snapshot-linux-lock.json)
records `torvalds/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
including [`fs/ext2/dir.c`](../tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c),
blob `e17bbc7598c143b5562df91b4dfee7e845a6b096`.

These **two different pins** support bounded layout, cookie, tombstone
and refusal-position facts, not whole-version equivalence or an
executable original-C syscall oracle.

## First source checks and remaining work

After materializing the complete frozen cohort, the intended first two
commands from the repository root are:

```sh
/usr/bin/python3.12 -I -S -B tools/author_ext2_dir_legacy_emit_batch_v1.py --check
/usr/bin/python3.12 -I -S -B tests/test_ext2_dir_legacy_emit_batch_v1_source.py
```

The main controller must pin the actual interpreter identity. The first
command checks files, derivation and ABI; the second runs the new model
contracts. **Both remain unexecuted here** and need separate result evidence.

Native compilation, decoded graph and stack accounting, protected-memory
observations and actual retained HIA calls remain separate work. The
existing **65,536-byte stack gate remains unchanged**; no old stack or
native PASS transfers to this graph. There is no FD/OFD generation
transaction, state lock, faultable user-memory adapter, nr78/default
routing, kernel-image adoption or guest result. The ABI retains
`default_runtime_integrated: false` and full Linux acceptance `HOLD`.
