# f12: proposed normal atomic and fence contract

This packet fixes a conditional architectural contract for the source primitive `x86.atomic.cmpxchg64(a,e,d)` and the success-path `x86.fence.mfence()`. It does not adopt a complete f12 machine proof, observe a target, or establish mappings, memory permissions or a scheduler protocol. The existing source-scope packet remains unchanged.

The machine-readable contract is `normal-primitive-contract.json`. Its assumptions are deliberately explicit: they are requirements for a later composition proof, not conclusions extracted from an integer address.

## Fixed project boundary

The full HIA source is Git blob `d4de068775008199b30699cd89f756220d5b8f6a`; f12 is the complete 3,613-byte function `d2ca96708288209b36773c066e6fdb644f098555`. The object is the complete 73,120-byte `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`. All three whole identities are in the JSON contract.

Source contract `7b156686333a36837a43f00720c1c56eb00b8420` and independent source review `9508c94b7b51db947c60ae27d52a8409c45594f3` already separate the opaque result Q from the supplied before snapshot. The earlier independent read-only receipt `bec763` bound the fixed LOCK bytes `f0 48 0f b1 0a` at text offset 24,882 to this whole object. That observation is preserved in `evidence-boundary.json`.

A new environment did not contain the old object path. No missing file was treated as a successful new byte check; no archive, decoder, proof or target was replayed. The source fence is fixed, while the new complete suffix decode and post-atomic machine relation remain separate work.

## The primitive return is an event-time value

Let S be the admitted eight-byte physical cell, e the expected value, d the replacement, and q the value seen at this atomic event. The contract's normal result is q in both comparison cases. Its case table is an instantiation of Intel's normal 64-bit CMPXCHG operation, not a statement that q equals the function's earlier snapshot. Failed comparison still belongs to the instruction's write-access contract. See [CMPXCHG, Vol. 2A 3-194–3-195](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf#page=312).

This distinction matters to the source composition. The earlier source analysis gives e = ((G+1)<<32) | afterbits and d = ((G+2)<<32) | B. A future machine relation must establish those exact values in RAX and RCX, with a in RDX, at the fixed instruction. It must then preserve the actual returned q through the compiled value transport before source Q may be instantiated with q. An address guard and an instruction mnemonic cannot establish that connection.

In the proposed concurrent history, another participant can act after this event. For example, CAS may write d, a compatible participant may subsequently write z, and f12 may later return 0. This is a paper illustration of the contract's quantifiers, not an executed scenario. Therefore a successful result does not promise that S still contains d when the function returns. Likewise return 66 does not imply that the shared cell was globally unchanged throughout the invocation.

## Chosen memory and ownership premises

The proposed profile uses ordinary coherent WB RAM. It requires valid effective read and write permission for the whole operand on either outcome, a stable lifetime and translation, natural eight-byte alignment and a single admitted cache line. The contract intentionally does not cover device registers, MMIO, WC semaphore storage, non-coherent DMA or a persistence protocol. These restrictions are sufficient premises for this particular proof interface; they are not a claim that every excluded architectural case is impossible. Intel discusses the applicable semaphore discipline and split/UC-lock exceptions in [Vol. 3A 11.1.2.2–11.1.2.3](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf#page=318), and memory-type ordering in [11.2.5](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf#page=331).

Physical separation is required. Relative to actual f12 RBP P, the complete caller-plus-helper activation/control envelope is [P-4432,P+16), including the incoming return word. The shared cell must also be separate from code, external argument/result storage and other private proof-owned cells. Virtual-address inequality is insufficient if two addresses alias the same physical storage.

The source tests a != 0, a < 2^47 and a mod 8 == 0. They establish numerical restrictions only. They do not establish page permissions, effective memory type, fault-free access, lifetime or physical ownership. Existing helper assumptions for normal probes, CALL/RET, register transport and CET remain in force.

Concurrent access to S and private-frame ownership are different assumptions. The contract permits other participants to change S in a compatible eight-byte atomic-object history. It excludes interference with private code, stack, inputs and result storage. A stronger whole-invocation exclusive-ownership model is possible, but it must be separately supplied; the CAS event does not create it.

## MFENCE and the return boundary

The draft imports the normal memory-order relation described in [MFENCE, Vol. 2B 4-15](https://cdrdv2-public.intel.com/929354/253667-093-sdm-vol-2b.pdf#page=23). This instruction orders the executing processor's preceding and following loads/stores. It does not serialize the instruction stream or prohibit speculative cache fills. Its availability and normal completion are premises.

For f12, Q == expected chooses the success block. Returning 0 additionally requires the fence and all later stores, stack restoration and RET to complete normally. Q != expected chooses stale, whose normal source result is 66 and whose source path contains no MFENCE. Rejection before the primitive gives source result 65 under that route's separate machine correspondence. A fault is not converted into either status by this document.

If an atomic event commits and a later instruction fails, the draft does not invent rollback or a successful return. It assigns no interrupt-masking, preemption-disable, scheduling, fairness, durability or device-completion guarantee. Intel's ordering rules for locked instructions are relevant context ([Vol. 3A 11.2.3.8–11.2.3.9](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf#page=327)); they do not justify deleting the existing fence or prove the complete kernel protocol.

## How this can be used next

A later proof may use the proposed normal primitive as an explicit assumption after binding the actual boundary registers, destination identity, permissions, ownership and environmental model. It must separately establish post-instruction value/flag transport and the normal fence/epilogue paths. The full-u64 selector result remains unchanged; no new range restriction is added here.

The bibliography uses Intel's official September 2026 revision 093 PDFs with both printed and one-based PDF page numbers. No complete PDF was archived or cryptographically pinned. Companion XOR and LOCK references are provided for the suffix decoder, not as evidence that it has run.

This work performed reference reading and document preparation. It made zero calls to project proof methods, decoders, compilers, target code, emulators or guests, and changed no Git ref. All old runtime and stopped-owner boundaries remain in place.
