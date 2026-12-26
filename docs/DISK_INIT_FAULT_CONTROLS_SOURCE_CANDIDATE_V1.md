# Default fault-control capture: isolated HIA source candidate

The current default runtime still uses arch/x86_64/disk_init_callback_dispatch_boot.S. This candidate adds a separate complete arch file and a three-scalar HIA helper. It changes no BOOT variable, Makefile, builder, CI or execution hook. One reversible source span replaces the four CR-read/push pairs after the original15 GPR saves and CLD.

## Capture and refusal behavior

The new caller reserves32 bytes, passes actual RSP, fault_stack and fault_top in RDI/RSI/RDX, then calls the future native_disk_init_fault_controls symbol. The HIA source exports f0; its required native alias is an explicit future link obligation. Only zero reaches the unchanged publisher arguments. Any returned nonzero word remains in RAX; the caller restores32 bytes before jumping directly to original fatal_status. A refused prefix is never published.

Complete unsigned64 arithmetic validates alignment, positive/ordered low addresses, the16384-byte stack, exact cap=top-208, nonwrapping cap+208 and cap+32, and the176-byte transported tail. All data checks precede CR reads and explicit capture writes. Native argument marshalling, frame allocation, stack probing and private stores happen earlier. Valid IST1 and mapped private stack remain external preconditions; these numeric guards cannot make invalid RSP safe.

CR reads remain CR4, CR0, CR3, CR2. The low-address output layout is CR2@0, CR3@8, CR0@16, CR4@24. Existing kernel-tlb dword writes store low32 then high32 at offsets24,28,16,20,8,12,0,4. Unsigned shift32 and wrapping u32 casts preserve full64 bits. These are eight writes with partial intermediate prefixes; they are not atomic64 replacements or an atomic CR snapshot. The new helper adds no CAS/RMW instruction. Its capture writes and native private-stack effects remain explicit obligations.

The complete publisher and following restore/fatal suffix remain identical as source. The unchanged publisher transports capture[32,208) to record[0,176), controls to record[176,208), preserves record[208,256), and writes phase15 at runtime+16. Its diagnostic is ((vector*2^32) mod2^64) OR full64-bit error. No error truncation is introduced. Hardware faults or UD2 during handling are not ordinary -22 refusals and receive no nested-fault qualification.

## Source stack bound

The helper has one function, three blocks with39/40/2 instructions, three physical scalar parameters,74 contiguous SSA names and no HIA callee. Pinned compiler source gives1776 private bytes and112 wrapper bytes. Two saved RBP words and two return addresses add32 bytes. With208 bytes of entry/capture debt, the new peak is2128.

The independent runtime peer's197-check source package gives retained publisher peak2432 and stop peak3984. These calls return sequentially, so the composite source bound is max(2128,2432,3984)=3984. Existing policy requires3*3984+4096=16048 of16384 bytes, leaving336 bytes of policy margin.

This arithmetic is not a new object or loaded-image proof. The existing fault checker binds the old82-byte prefix. It does not accept the changed arch source. Required alias application, exact new prefix, compiled object and both loaded-image/stack qualifications remain pending. No compiler, assembler, HIA VM, native subject, guest, H terminal or runtime producer was executed.

## Finite data and independent review

The457 complete byte/u64 inputs have332 admitted captures and125 ordinary geometry refusals. They cover all64 bits of each CR, full-width pointer boundaries, arithmetic wrap attempts and42 vector/error pairs. Each successful output includes eight complete intermediate prefixes,208-byte capture,256-byte record and512-byte runtime image. These are finite mathematical data, not CPU or HIA traces.

The author source generator, static checker and byte model are author evidence. kernel_cut_peer performs the independent source/data review; kernel_runtime supplies the separate compiler-layout/stack review. The ABI binds actual privileged lowering/admission, integer cast/shift and scalar export implementations in the locked Hepta revision. An ordinary opcode catalog is not used as privileged code-generation qualification.

Exclusive mapped fault-stack ownership, no concurrent observer, first non-reentrant exception, retained hardware/error shape, and original FRED/CET/physical-root exclusions remain necessary. No recovery or IRET return path is added.
