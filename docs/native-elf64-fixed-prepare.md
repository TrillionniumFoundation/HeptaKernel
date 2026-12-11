# Native fixed-layout ELF preparation

`src/elf64_fixed_prepare.hepta` coordinates the existing ELF admission,
page-plan, page-fill and initial-stack owners through ordinary native HIA
calls. It accepts an immutable file image and fixed placement request, and
prepares code, data and stack pages in one exclusively owned work allocation.
It derives the virtual `AT_PHDR` address and publishes the initial RIP/RSP
receipt only after all preparation succeeds.

This owner has no page-table, CPU-entry, process replacement or allocator
authority. Its host qualification is separate from execution of a disk-loaded
program. The [disk-init contract](disk-init-runtime.md) defines the surrounding
fixed-process runtime and its remaining Linux and architecture requirements.

## Interface and storage

```text
native_disk_exec_prepare(image: readbuf, request: readbuf, work: mutbuf) -> u64
```

The request has exactly 32 bytes: version 1, code VA `0x40000000`, data VA
`0x40004000` and stack VA `0x40002000`. The image is at most 65,536 bytes and
must remain immutable during the synchronous call. Work has exactly 98,304
bytes; its first 128 bytes must initially be zero. The caller supplies
disjoint resident roots and exclusive work ownership.

| Work region | Offset | Bytes |
| --- | ---: | ---: |
| Final published receipt | 0 | 128 |
| Metadata, admission, plans and small provider receipts | 128 | Within first 4 KiB |
| Code page | 4,096 | 4,096 |
| Four data pages | 8,192 | 16,384 |
| Initial stack | 24,576 | 4,096 |
| Private fill packet and image envelope | 28,672 | 65,584 |

For direct physical page mapping the caller must additionally provide a
4 KiB-aligned work base, retain the allocation while any page is mapped, and
keep its receipt/scratch private. The owner does not allocate or check physical
mapping provenance. A published receipt cannot be cleared and reused while
those mappings or references remain live.

## Admission and publication

The supported file is ELF64 x86-64 `ET_EXEC`, with program headers at offset
64, entry size 56 and exactly two `PT_LOAD` records. The first segment is RX,
file offset zero, code VA `0x40000000`, memory size 4 KiB and file size from
176 through 4,096 bytes. The second is RW, file offset 4,096, data VA
`0x40004000`, memory size 16 KiB and file size at most 16 KiB. The entry must
lie in file-backed executable bytes. Existing providers enforce their ELF,
alignment, bounds and permission checks.

HIA proves the complete 112-byte program-header table is inside the first
file-backed segment and translates its offset to `0x40000040`. It completes
all five page plans before any code/data-page materialization. It then fills
the code and four data pages, initializes the entire stack page, calls the
existing stack owner and publishes the final receipt, writing its magic last.

The receipt contains the admitted entry, initial stack pointer, translated
`AT_PHDR`, program-header sizes/counts, image size and code/data/stack layout.
The caller must require both a zero return and a valid receipt before mapping
or executing the prepared pages. Publication is synchronous and exclusive;
there is no concurrent-observer or hardware-atomic transaction claim.

| Refusal | Result and preservation |
| --- | --- |
| Invalid request or root shape | `-EINVAL`; no published result |
| Already published receipt | `-EBUSY`; complete work retained |
| Image exceeds capacity | `-EFBIG`; no published result |
| Invalid ELF or fixed placement | `-ENOEXEC`; output code/data/stack and final receipt retained; scratch may change |
| Unexpected provider failure | `-EIO`; receipt remains unpublished; late materialization is not rolled back |

The four providers retain their previously qualified source bodies and exact
native object bytes. The new coordinator adds four static rel32 call sites;
the plan/fill sites execute in bounded loops. Static sites are not dynamic
call counts.

## Build partition and host qualification

The coordinator and four providers form one closed five-object graph admitted
by the unchanged gate24: nine ABI records and four rel32 calls. The full native
composition separately admits 28 disk/VFS objects with 63 ABI records and 40
rel32 calls, and four memory objects with seven ABI records and three rel32
calls. Six privileged terminals bind separately. There are no cross-graph
imports or new unified 43-object admission rules.

`tests/disk_init_prepare_build_support.py` retains each original sub-report and
passes it only to its matching verifier. It checks the complete new 43-object
composition, source and object identities, relocation targets and final
ELF64/ELF32 load bytes. The host entry can also build only the five-object
preparation graph.

Run the host campaign with the same Core, borrowed-view and disjoint compiler
profiles described in the [build guide](build.md):

```bash
make test-native-elf64-fixed-prepare \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler
```

The formal repository-source host run passes 95 actual native calls: 32
successes, 31 ordinary refusals and 32 repeated-publication refusals. Complete
work comparisons cover 9,240,576 bytes. Raw input/output roots, guards,
allocation addresses, source snapshots and native text are retained. This
host result does not itself qualify page mapping, CPU entry or execution of
the new owner in a guest.

## Disk-init runtime adoption

The default disk-init runtime now invokes the coordinator once and installs
the six code/data/stack user PTEs only after its zero result and valid final
receipt. A fresh ten-boot PC/Q35 campaign uses one unchanged image. Four
independently created disk programs complete 308 actual syscall/return pairs.
Two bad-ELF boots return `-ENOEXEC` from the coordinator; two missing-file,
one actual low-memory and one actual conflicting-module boot refuse before
calling it. Every refused boot retains unmapped execution-page leaves.

The actual guest compares the complete 98,304-byte work allocation, including
its final pages and private provider scratch. The bootstrap no longer reads
ELF headers or sequences these providers. It retains physical mapping and
CPU-entry marshalling; the runtime qualification does not remove those
architecture requirements or add arbitrary process replacement semantics.

General ELF layouts, dynamic linking, arbitrary argv/envp, Linux execve,
process replacement, concurrent ownership and whole-Linux acceptance remain
separate requirements.
