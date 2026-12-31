# Runtime105 exec workspace static allocation candidate

The retained-input experiment reproduces the original runtime105 link exactly, then creates a separate candidate with a 522800-byte writable NOBITS owner. The default image and its source/ABI selectors remain unchanged.

## Actual input and layout

The authority is the original BUILT runtime105 from Actions run 52919358826. Its report is 6907194 bytes, SHA256 `f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47`. It remains runtime-unqualified.

The original ELF64 is 2548040 bytes, SHA256 `162c7c645bbb0776ae762b3329ea921bd4f19ef11c7ca70c6b2438c77f9f7474`; ELF32 is 2542432 bytes, SHA256 `338bb6c136fd6f61d0d3f83ec67b7bac0a8267e1cfbf15a6a1f34dfc82a0e6d1`. Both actual images also compare byte for byte with the older 52903257961 images; the older FAIL report is not used as the newer admission result.

All intervals below are half-open.

| Region | Start | End | Bytes |
| --- | ---: | ---: | ---: |
| system_context | 0x401000 | 0x41f000 | 122880 |
| Boot stack | 0x42d000 | 0x43d000 | 65536 |
| Fault stack | 0x43d000 | 0x441000 | 16384 |
| Syscall stack | 0x441000 | 0x481000 | 262144 |
| IRQ stack | 0x481000 | 0x4c1000 | 262144 |
| Original readonly extra | 0x4d2000 | 0x5df000 | 1101824 |
| Candidate workspace | 0x4d2000 | 0x551a30 | 522800 |
| Candidate required readonly extra | 0x552000 | 0x5df000 | 577536 |

The candidate workspace is disjoint from all 38 real resident roots, every original SHF_ALLOC section, and the DMA, device-context and snapshot reservations. The original tail belongs to a readonly metadata view, so it cannot be borrowed as an existing mutable workspace.

The candidate grows the writable LOAD by 524288 bytes: 522800 bytes of workspace and 1488 bytes of trailing alignment. Its page-aligned image end is 0x552000. All four stacks and all other original roots retain their addresses.

## Exact replay and candidate checks

The reader decodes both ELF classes and independently checks their symbols with the original pinned nm/objdump. The link experiment verifies all six original Python/GNU tool identities in Debian image `sha256:1acd5999cb033719ea0e953e78b71e455c5c7329a4e5a7d026ad2729d469c970`. Original inputs are mounted read-only.

The observer and ordered list of 105 native objects are admitted by original hashes, copied to memfds with all four seals (mask 15), and read back. The four metadata selectors retain their order. Before the candidate is assembled, the original link and ELF conversion reproduce both original images byte for byte.

The new object has exactly one nonempty allocated section: writable NOBITS, alignment 16, 522800 bytes, with no executable instructions or relocations. The linker places it after the original page-aligned BSS end, preserves the original assertions, and adds workspace start/size/alignment assertions.

The result is `STATIC_CANDIDATE_LAYOUT_PASS`.

| Candidate | Bytes | SHA256 |
| --- | ---: | --- |
| ELF64 | 2548200 | `3063705968b0eff244fad45ca40e63afb935ef5b0cea5b49679cc8b7a41f2669` |
| ELF32 | 2542564 | `c65614d649ed3ba0f4fe8797c17758e04d1848871a8bb25444dc397153850776` |

The RX LOAD remains unchanged. The RW LOAD retains address 0x400000, physical address, file offset, alignment and 126976 file-backed bytes; only its memory size changes from 860160 to 1384448. The workspace has exactly one RW LOAD owner.

All 643 original symbol names retain values and attributes except for `__kernel_end`. All ten HIA metadata sections remain byte-identical. No original native object references that boundary.

The six actual observer relocations targeting `__kernel_end` are at 0x100128 (.text.boot, PC32/addend -4), 0x336c30, 0x337480, 0x337540, 0x337568 (.rodata, absolute64), and 0x400068 (.data, absolute64). Original object/linked symbols anchor their section bases. Every old relocation byte is checked against its exact calculation; every allocated file-backed byte must then match after only those six calculated replacements. The two candidate ELF classes have identical allocated layout and bytes.

The linked boot request's four initial u64 values become [0, 0, 0x100000, 0x552000]. This binds the image end but does not invent a bootloader's magic, info pointer or metadata.

## Metadata and remaining caller boundary

The original HIA memory-admit contract fixes low=1048576 and startup=184240, copies the startup request's first 32 bytes into its separate 16384-byte work view, and delegates to boot memory admission.

Boot admission requires base=0x100000, page-aligned base < end <= 0x5df000, and exactly `len(extra) == 0x5df000 - end`. It validates the complete image reservation and high metadata interval against E820. High metadata pointers are indexed relative to end; pointers into the newly claimed interval cannot retain their old placement.

The candidate therefore requires extra to start at 0x552000 with length 577536. There is no additional fixed minimum extra length. Existing limits remain 70 metadata records, 64 modules, 128 E820 entries / 3584 mmap bytes, and 4096 bytes including NUL per string. Expanding the image does not itself add a metadata descriptor. A real loader's placement for this candidate has not been observed.

This experiment performs zero HIA compiler invocations, zero native subject calls and zero guest executions. One data-only assembly invocation creates the new owner object. Both links, both conversions, all reader streams and exits are retained. The before/after identities of 111 original inputs are unchanged.

The candidate supplies a concrete static RW owner. It does not yet grant a live HIA mutable view, establish caller lifetime, link the separate full 18-object exec-path graph into runtime105, or prove the combined callback stack. Caller acquisition and the real HIA entry are the next integration work. The scalar geometry helper remains a numeric precondition, not an ownership certificate.

Evidence is retained under `validation/runtime105-exec-workspace-allocation-20261231-a10c/`: source, exact replay images, candidate assembly/object/linker/images, reports, complete command streams, manifest and publication record. Original reports are archived as bytes.

## Revision r2 admission checks

Revision r2 preserves all r1 source, reports and archived bytes. It additionally checks the full original linker executable, options, script/output paths and 106 sealed descriptors before launching any builder subprocess. The reader explicitly checks the context's 122880-byte extent and only reports the original report/images as unchanged after checking those identities.

The embedded container digest is labeled an expectation. The retained outer runner records the actual Docker container Image identity for all four runs. The revised reader and positive candidate pass. Two altered command fixtures, a different linker executable and a changed page-size option, are rejected with zero subject tool commands. All four baseline/candidate ELF files from r1 and r2 remain byte-identical. No HIA compilation, native subject call or guest execution is added.

The publication archive includes the original r1 archive, manifest and publication record without modification, plus the r2 sources, positive reports, both rejection reports and actual container records.

## Revision r3 exception result

Both tools now force status FAIL in their exception handlers. This closes the reader's late-failure window after a layout plan was populated but before the historical comparison completed. A real r3 reader run used the admitted newer images and an absent owned historical directory: its four reader commands succeeded, the comparison raised FileNotFoundError, the report remained FAIL, and the process exited 1. The enclosing regression reports PASS because rejection was required.

The successful allocation/link and the two altered-command controls remain the actual r2 runs. They were not rerun or relabeled as r3 builds. The final r3 source change is the fail-closed exception assignment; this targeted reader control is the additional execution. The final archive contains the unchanged r2 archive/manifest/record, which in turn retain all r1 evidence.
