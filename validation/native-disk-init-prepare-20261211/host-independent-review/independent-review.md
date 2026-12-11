# ELF fixed preparation coordinator: independent host and native review

**Result: PASS for the formal host evidence, source contract, native closure and retained link. Actual coordinator runtime integration is pending.**

The authoritative inputs are the actual repository files and formal reports, rather than the earlier prototype trace. No implementation file, raw artifact, reference or earlier validation capsule was modified. The reviewer made no native/provider calls and started no VM.

## Frozen identities

| Input | SHA-256 |
|---|---|
| `src/elf64_fixed_prepare.hepta` | `9058a1e7a467488c79a14094ea3c5e36e8a0eb6aef699e105afd58118ee20b6a` |
| Formal host report | `fb725041211c9b9bbe627ee0a720c1c7ff637b4bddd879255cd798e902c86e92` |
| Formal host raw trace | `7bc716a7188616cc6d84634727477bf3058485207aafb555b7b32e6e412b6ca5` |
| Formal 43-object native report | `047e5ffa1a0c7d5f3f3494f21f5dd152cac378ebd5fe8808021e4866b115fb3f` |
| Retained portable link report | `a456492781f8b2c771fec03c33cbedf3562286350e8e5cd9934b11329f366774` |

Formal report locations:

- `/tmp/heptakernel-elf64-fixed-prepare-host-r1/report.json`
- `/tmp/heptakernel-disk-init-prepare-native-r1/report.json`
- `/tmp/heptakernel-elf-prepare-prototype/portable-link-r1/readiness-report.json`

## Independent raw recomputation

A separate stdlib Python model read the original trace allocations and independently calculated the ELF admission result, fixed policy, every plan, all five filled pages, the stack page, receipt, cache, fill packet and all preserved work bytes. It did not import the project's expected-output helper.

All **95 calls** match: **32 success, 31 ordinary refusals, 32 busy-receipt reuse refusals**. The review compared **9,240,576 work bytes** and **20,678,344 before/after allocation bytes**, including **36,480 guard bytes**. Successful calls prepare **786,432 page bytes** and publish **4,096 receipt bytes** in total. All recorded ABI pointers and lengths match the three raw allocations; their host address intervals are disjoint. Image and request remain unchanged.

The successful set includes code file lengths 176, 257 and 4096, data lengths spanning empty, partial page, page boundaries and the full 16 KiB allocation, entry boundaries, alignment 0/1 and a 64 KiB image with an unused tail. Refusals cover ordinary format and fixed-layout mismatch, exact root lengths and policy words, oversized image and receipt reuse. Their complete work bytes match the declared failure stage.

## Source and provider contract

The new owner retains the existing native metadata/admission, page-plan, page-fill and initial-stack providers. The current host source inputs and snapshots (79 files) and full native inputs and snapshots (136 files) were reread. The owner has two byte-identical compiler outputs. Each provider adaptation preserves the entire original body, changing only the explicit profile/export wrapper and first public definition. Existing compiler identities and locks remain unchanged.

The native ABI accepts an immutable image of at most 65,536 bytes, an exact 32-byte request and an exclusive 98,304-byte work root. The request fixes version 1 and CODE/DATA/STACK virtual addresses `0x40000000`, `0x40004000`, `0x40002000`. The three roots must not alias.

The metadata provider runs before fixed PHDR reads. The owner then requires ET_EXEC, phoff 64, phentsize 56 and exactly two PT_LOAD entries. The code segment is RX at CODE, file offset 0, memory size 4096 and file size 176..4096. The data segment is RW at DATA, file offset 4096, memory size 16384 and file size 0..16384. Entry must lie in actual code file bytes. These checks preserve the bounded placement policy moved out of assembly. They justify native receipt AT_PHDR=CODE+64 for this exact layout; they do not implement a general PHDR mapping algorithm.

All five page plans complete before output-page writes. The local loop and freshly written selector constrain plan indices to the five valid records. The cached image length is overwritten only after the image limit check. The fill packet and output-page slices fit their fixed enclosing regions. Fill page selectors derive from the unchanged, bound plan provider for this already-admitted layout. The owner checks every provider return before advancing.

| Work region | Offset | Bytes |
|---|---:|---:|
| Receipt | 0 | 128 |
| Metadata | 128 | 32 |
| Admission scratch | 160 | 64 |
| Selector | 224 | 16 |
| Five plans | 240 | 200 |
| Five fill receipts | 440 | 80 |
| Stack request / receipt | 520 / 560 | 40 / 16 |
| Cache / counters | 576 | 64 |
| Code page | 4096 | 4096 |
| Four data pages | 8192 | 16384 |
| Stack page | 24576 | 4096 |
| Fill packet | 28672 | 65584 |
| Retained tail | 94256 | 4048 |

Successful fills overwrite full pages including BSS; the stack is explicitly cleared before preparation. The receipt fields are written after all preparation, and its magic is published last. This is a single exclusive-owner publication contract, not a concurrent atomic transaction.

Metadata failure becomes outer `-ENOEXEC` while retaining the provider's original status. Plan/fill/stack failure becomes `-EIO`. Receipt remains unpublished on those failures, but late failures may leave scratch or partially prepared pages changed. The existing host evidence does not inject internal provider failures; these branches receive source-contract review, not execution coverage.

## Native graph and link binding

The five-object host graph independently decodes to 9 ABI records and 4 declared rel32 calls. Its retained native gate returns order [1,2,3,4,0] with zero status. The shared ELF contains 72,563 text bytes; its complete text hash matches the recorded before/after loaded-text hash. The review reconstructs every object byte and patches only the four declared E8 rel32 fields. It does not reload the host library or claim to reread the departed process.

The full build contains the prior 42 objects, unchanged byte for byte, plus the new owner. All 43 match the portable build. Independent graphs are:

| Graph | Objects | ABI records | rel32 calls | Gate capacity |
|---|---:|---:|---:|---:|
| Disk / resident VFS | 28 | 63 | 40 | 32 |
| ELF preparation | 5 | 9 | 4 | 24 |
| Boot memory admission | 4 | 7 | 3 | 24 |
| Privileged terminals | 6 | Separate profiles | 0 | Separately bound |

Export names are unique; every import resolves with the same parameter/result/effect/contract fields inside its own graph. There are no cross-graph externs. This is not a unified 43-object or mixed-profile gate.

All **1,234,049 native text bytes** and **47 rel32 fields** bind independently in the retained ELF64 and ELF32 images. Allocated sections and complete PT_LOAD file bytes agree; load memory ranges are disjoint and contained in `[0x100000,0x2dc000)`, below the DMA reservation beginning at `0x3ff000`.

**That link uses the old bootstrap. It has no relocation to `native_disk_exec_prepare` and supplies no evidence that the new owner ran in a VM.** New runtime qualification must establish its actual CALL arguments and result, output mappings, resource admission and subsequent user execution.

## Runtime review requirements and limits

Only work+4096..28672 may become the six user pages; receipt, cached metadata, fill packet and unused tail remain private. Work must be page-aligned and retained while any output page is mapped, and the image/request/work roots must remain physically disjoint. A successful receipt must supply actual entry and RSP, while the initial raw frame keeps its existing 16-byte alignment. Runtime should retain the full preparation work and distinguish outer status from provider status.

No source correctness blocker was found within this contract. Qualification remains limited to the fixed two-segment executable policy and existing bounded native providers. It does not establish arbitrary ELF loading, dynamic linking, process replacement, general execve, faultable usercopy or full Linux acceptance.

