# Checkpoint 255: fault-control capture in HIA

This checkpoint delivers an isolated source candidate derived from the current default fatal-trap assembly. It does not change the active BOOT selection, builder, Makefile or CI. The seven canonical files are listed in row-map.json. Complete source and review bodies, including original implementation provenance, are reachable through that map.

## Behavior

The candidate reserves a32-byte control prefix and passes the actual capture pointer, fault_stack and fault_top. The HIA helper validates the complete208-byte capture geometry and16384-byte stack relation before its explicit CR reads/output stores. It preserves CR4,CR0,CR3,CR2 read order and writes each full64-bit value through low32 then high32 stores. The final low-address layout is CR2,CR3,CR0,CR4. Exact zero calls the unchanged publisher; returned nonzero restores32 bytes and carries its complete RAX value into original fatal_status. The original15 GPR saves,176-byte frame transport, publisher, restore/fatal suffix and all other candidate assembly bytes are preserved by the single-span complete inverse.

## Completed root review

| Reviewer | Complete inputs | Checks | Root comparison |
| --- | ---: | ---: | --- |
| Author source and finite data | 28 | 10388 | Complete expected result byte-for-byte equal |
| Independent source and byte data | 12 | 25580 | Complete expected result byte-for-byte equal |
| Independent compiler-layout/stack source | 38 | 197 | Complete expected result byte-for-byte equal |

Root called each new pure JavaScript reviewer exactly once. The author reviewer runs its bounded457-input mathematical byte model. The independent reviewer uses its own mathematical model and old read/push layout specification. Neither is HIA, VM, compiler, assembler, native, guest or runtime-producer execution. Earlier raw/subject qualifications were not rerun.

All457 complete inputs are retained:332 accept and125 refuse. The input set includes256 individual control-register bit witnesses and42 full-u64 vector/error combinations. Every intermediate32-byte prefix after each of2656 dword writes is checked. The modeled memory endpoint is immediately before the unchanged fatal_status/stop reporter; later reporter and compiler-private-stack writes are excluded.

## Offline review recipe

Resolve each role from row-map.json and require the complete bytes, SHA256, Git blob and mode identity. Preserve input insertion order from the relevant index. The three frozen new entries are reviewDiskInitFaultControlsCandidate(T,I), reviewDiskInitFaultControlsIndependent(T,I), and reviewFaultControlsStackSource(T,I). Compare I.canonical(result) with the entire expected file, including every row and scope field. Check numbers alone are insufficient. Source generators, old reviewer donors, Python compiler/checker bodies and overlays are inert evidence.

The root qualification objects already record the completed full comparisons. The13 original Hepta source objects were copied byte-identically into HeptaKernel through actual CREATE/full GET. Their original repositories, original read records and target responses remain in the source-custody object. This does not replace or erase the recorded404 for the missing locked generated candidate.hepta. All source objects are included in the checkpoint map; no missing compiler source was reconstructed.

## Conditional stack budget

The pinned source-layout rules yield1776 private helper bytes and112 wrapper bytes; saved RBP values and return addresses are included. With entry/capture debt the helper peak is2128 bytes. The unchanged publisher peak is2432 and stop/report peak3984. These stages execute sequentially, giving a maximum of3984, not their sum. The existing policy needs3*3984+4096=16048 of16384 bytes, leaving336 bytes of policy margin. This is conditional source-layout evidence.

## Required executable evidence

The f0 to native_disk_init_fault_controls native alias has not been applied. Actual new helper/caller objects, exact relocations, complete linked native inventory, both loaded images and a new-prefix machine-stack proof remain pending. The old checker binds an82-byte capture prefix and cannot supply a PASS for this candidate. No default adoption or execution hook is added.

Valid first non-reentrant entry on active IST1, an actually mapped writable exclusive stack, stable roots and the original hardware/error shape are preconditions. Wrapper/prologue/probe accesses precede the HIA numeric guards. Ordinary refusal has no explicit helper CR/output effects, not zero machine-stack accesses. Two dword writes are not an atomic qword, sequential CR reads are not an atomic snapshot, and a hardware fault can retain partial writes without ordinary-22 recovery. NMI, nested fault, SMP, DMA and live ownership qualification are not supplied.

## Publication and project status

The release includes exact expected-old file identities. Publication checks the complete changed-tree delta, retained objects, commit parent/tree and a nonforced expected-head update followed by a fresh main read. The actual post-publication receipt is separate from this prepared source review.

Coverage changes append this checkpoint only. Every other coverage field, including full_rewrite_complete=false, remains unchanged. This source migration does not close the whole-Linux architecture/ABI, syscall/UAPI, driver/configuration, concurrency or workload obligations.
