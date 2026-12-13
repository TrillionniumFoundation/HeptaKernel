# Bounded owned readv/writev checkpoint

This checkpoint qualifies owned-page vector arrays and payloads for x86-64
`readv` (19) and `writev` (20) in the fixed disk-init runtime. It retains two
resident files of at most 4,096 bytes each, eight descriptor/OFD slots, one
process on one BSP, and stable mappings throughout each call. Full Linux,
general filesystem, scheduler, SMP, and fault-recovery acceptance remain HOLD.

All 32 PC/Q35 boots use one 77-object ELF32 image, SHA-256
`f1812a3ed6fc2b0765185c2eb0121c3abec64ec952ec74263b203cb32f5ea752`. The programs complete 1,010 actual SYSCALL entries
and 1,010 returns. The mandatory synchronous boot-stack proof passes with a
20,032-byte bound, a 64,192-byte required capacity under the unchanged policy,
and a 65,536-byte reservation. The final kernel end is `0x3db000`, leaving
147,456 bytes before the DMA reservation.

| Guest campaign | Boots | Syscalls / returns |
| --- | ---: | ---: |
| iovec-guests | 8 | 224 / 224 |
| rw-guests | 4 | 116 / 116 |
| pio-guests | 4 | 150 / 150 |
| fstat-guests | 4 | 140 / 140 |
| stat-guests | 4 | 146 / 146 |
| path-guests | 4 | 122 / 122 |
| open-guests | 4 | 112 / 112 |
| Total | 32 | 1,010 / 1,010 |

The eight vector boots include 62 readv and 34 writev calls. They exercise
complete 1,024-entry import, unaligned arrays across five physical pages,
noncontiguous backing, read-only tables, table/output aliasing, mixed legacy
and owned buffers, error order, append, sparse first-byte faults, and partial
prefixes. All 24,576 newly reserved scratch bytes are compared in every boot,
for 196,608 bytes total. Complete user and anonymous pages, canonical file
state, allocator/page-table publication, and return-register records are also
checked. The observer reads and stops the guest; it does not write live memory
or registers. Per-call kernel state is not captured.

The vector observer accounts for 279,842 imported table bytes and 9,248 payload
bytes. Its detailed records distinguish 288,986 bytes in 188 owned-terminal
transfers from 104 bytes in six legacy direct copies. These totals must not be
presented as exclusively privileged transfers. There are 12 complete 1,024-item
imports, 22 noncontiguous import transfers, eight noncontiguous payload
transfers, six positive partial results, and two sparse zero-prefix effects.

Four native host campaigns pass 1,279 entries: 325 vector cases using the real
caller and six real scalar providers, 270 owned-open cases, 582 retained
caller-ordering cases, and 102 pathname cases. The vector set includes 285
comparisons with the prior independent one-page model. Host memory doubles
are not actual privileged execution; the guest suite supplies that separate
qualification.

`report.json` binds the 17 changed files to reviewed parent
`0c7dc24a45ecbc1a18c352163e561f8ce262a095` and records the campaign summaries. The original
records retain full native objects, compiler/source snapshots, linked images,
proofs, commands, normal user programs, complete disks, guest memory dumps,
observer output, and host traces. The clean build and each campaign were
archived immediately after success. The earlier temporary evidence lost when
the execution environment reset is not used for this checkpoint; all reported
campaigns were rebuilt and rerun from the frozen sources.

The complete originals contain 13,428 files and
729,892,792 uncompressed bytes. Every archive member was read
back and checked against `original-file-index.json.gz`. Absolute paths in the
original reports are execution provenance; the index maps them to portable
archive members. Locked compiler and QEMU binaries remain external
prerequisites whose exact identities are recorded in the reports and locks.

Concatenate the 15 zero-padded `originals.tar.xz.part-*` files in
filename order. The resulting 29,636,968-byte archive must
have SHA-256 `6aa90e67ae129bee254e317157153afb699ba2f7021974749aa8175b8ac032e2`. The receipt also verifies every
part independently and the complete ordered concatenation.

See [the implementation contract](../../docs/native-disk-init-owned-iovec.md)
for import order, retained scalar semantics, context layout, and reproduction
targets. Independent Linux reference execution, if published alongside this
checkpoint, retains its separate reference kernel and environment identity;
it does not turn the fixed resident-file limits into general Linux parity.
