# Native ext2 disk ELF execution evidence — 2026-12-11

This package retains the complete final `build/native-ext2-exec-r1` campaign.
The campaign reports **PASS**: four real CPL3 executions and two exact native
ELF-format refusals on fresh PC/Q35 guests. All cases use the corrected ext2
parser whose native object SHA-256 is
`d0a651eb3a22047079c8f693c0f8f616b640ddd431ad9dc94c18af2b05fb0bb3`.

## Retained files

- [report.json](report.json): the complete original campaign report.
- [artifact-index.json](artifact-index.json): the size and SHA-256 of every
  archived file, the archive identity, and the tested source identities.
- [native-ext2-exec-evidence.tar.xz](native-ext2-exec-evidence.tar.xz): all 557
  campaign artifacts, plus the original report and artifact manifest: 559 files.
  Extracting it creates `native-ext2-exec-r1/`.
- `summary.json` and `whole-project-closure.json` are supplied by the integration
  owner separately. They do not replace or modify the original campaign report.

The archive preserves all frozen source inputs, mechanically adapted compiler
inputs, both native compiler outputs, native objects, observer objects, linked
ELF64 and converted ELF32 images, executable-file creation sources and objects,
formatter/debugfs/e2fsck receipts, complete disk images, complete binary traces,
QEMU commands and logs, and per-case observations. Compiler identities and
qualification receipts are recorded; the external compiler installation is not
copied into this archive. All archived members were reread and checked against
`artifact-index.json` after compression.

The retained `disk/manifest.json` records the base fixture before `/bin/init` is
inserted. Its earlier disk hash and pathname list are historical metadata, not
the final executable-disk manifest. `disk/executable-fixture.json`, each
`case-report.json`, and the top-level report identify the final post-insertion
disk; their final disk hashes agree with the actual archived backing file. The
original receipts and their hashes are preserved without rewriting.

## Actual guest observations

| Observation | Result |
| --- | ---: |
| Successful fresh QEMU processes | 6 |
| Actual CPL3 executions | 4 |
| Exact native ELF-format refusals before user entry | 2 |
| Independent disk ELF identities | 6 |
| Native objects bound in each executable format | 7 |
| Native 512-byte sector reads | 49,152 |
| Native completion polls | 224,886 |
| Complete backing-disk bytes compared | 25,165,824 |
| Complete native RAM snapshot bytes compared | 25,165,824 |
| Actual disk ELF bytes compared | 26,112 |

Normal workloads execute on PC and Q35 with both 1 KiB and 4 KiB ext2 block
sizes. The refusal pair uses valid 1 KiB ext2 disks containing an ELF with an
invalid magic byte. Both refusal guests observe the native admission result
`2`, zero page-plan/fill/stack/IRET calls, and zero user entries. A crash, generic
fault or timeout cannot satisfy either the normal or refusal oracle.

Both guest executable variants are frozen before any corresponding user ELF or
disk is created. Each `/bin/init` contains new random code immediates and new
random data. Its native-loaded CPL3 code computes a result from those bytes and
the initial stack auxiliary vector. The hardware observation includes actual
CS, SS, RIP, RSP, RFLAGS, result/token registers, an initial BSS-zero read, and
auxiliary-vector values. The two observed entry addresses, `0x1000100` and
`0x1000180`, come from the loaded ELF header.

Every case compares the complete ext2 file bytes, all seven observed 4 KiB
pages, final native block context fields, complete resident disk snapshot and
complete backing disk. Normal cases compare code/data/stack before and after
execution, plus the user page table, including RX code, RW/NX data, RW/NX stack
and an absent guard page. The disk and resident filesystem snapshot remain
byte-for-byte unchanged.

## Native owners and explicit bridges

Native HIA performs the virtio snapshot, ext2 stat/pread, ELF segment admission,
ELF page planning, file-to-page copying and BSS zeroing, initial stack creation,
and the actual IRET transition to CPL3. Every native object is compiled twice
with empty PATH and identical outputs. Complete object text bytes and actual
call targets are bound in both ELF64 and ELF32 guest images.

The four reused Core ELF helpers retain their original function bodies. Their
adapter replaces the profile header and first exported function definition
only, then uses the unchanged pinned borrowed-view compiler. The snapshot and
IRET use the unchanged pinned kernel compiler. Both compiler installations are
validated against their existing locks; no compiler modification is claimed.

Assembly remains responsible for Multiboot setup, the bounded two-PT_LOAD
placement policy, exclusive page-table/TSS setup, the `int 0x80` observation gate,
and independent byte collection. The observer contains no sector transport
loop or IRET fallback. It has no PCI/virtio register writes.

The ELF binding helper's `resident_buffers_disjoint` flag automatically checks
that all boot load segments remain below `0x300000`. Separation of the other
fixed snapshot, ELF staging, DMA, context and user-page regions was independently
reviewed from this fixture's address layout. That flag is not a general physical
memory ownership or DMA-authority proof.

## Scope

This establishes a bounded, eagerly loaded disk-to-user-execution path for two
fixed PT_LOAD pages and one initial stack. It does not establish VFS `execve`,
general task ownership/replacement, executable permission enforcement for a
general process, dynamic linking, arbitrary ELF placement, demand paging,
writable filesystem behavior, SMP, crash consistency, or default-boot adoption.
The interrupt gate is a test observer, not a Linux syscall implementation.
**Full Linux acceptance remains HOLD.**

Reproduce with `make test-native-ext2-exec`, the existing pinned kernel and
borrowed-view compilers, the qualified QEMU 10.0.13 binary and e2fsprogs. The
original report retains exact commands and tool identities for this run.
