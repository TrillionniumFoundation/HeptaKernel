# Default-frame task authority — compiled; runtime qualification pending

This candidate adds an ordinary HIA owner for the actual default syscall frame and the missing exit-cleanup boundary. It retains the qualified task_pair_authority source and both complete raw-wait/terminal provider objects. The exact source was **COMPILED** in GitHub run49445192540/job152204420191 at commit3d70dfd59ad4ea0de20dc4e98c65f26bd525a01a. The complete compile evidence is preserved in validation/default-task-authority-compile-ci-20261215/ and was independently read back at commit7b5c46536c90e1ef8e8b7360ede46994aabf6a6b. That run made **zero new native subject calls and zero guests**. It does not qualify default wait4, exit wake, a scheduler, TLS switching, fork or reclamation.

## Owned state and frame

The256-byte boot configuration binds two already-owned process identities/incarnations, distinct CR3 roots and the existing default user geometry. Both tasks may use the same user virtual addresses in different address spaces: text[0x40000000,0x40001000), stack[0x40002000,0x40003000], data base0x40004000 and the sole optional status address0x40004100. Initial user RSP need not equal the page top, and ordinary syscall RSP need not be16-byte aligned. The protected kernel frame address remains16-byte aligned.

The1408-byte authority retains the old1280-byte logical regions but uses the actual default GPR order. RDI/RSI/RDX/RCX are72/80/88/96; RAX is112 and the hardware return frame starts at120. CS/SS are0x43/0x3b. Original frames are saved in full at320 and480. The extra128 bytes describe the authority, two full runtime contexts, GS descriptor, three entry stacks, TSS and a supervisor alias/physical backing for the parent's four-byte status window. Source checks bound the nine virtual ranges and reject pairwise overlap. Only a future whole-image proof can establish mapping permissions, physical alias disjointness and actual ownership.

Initialization consumes protected bootstrap records, not user-supplied identities. The capture serial does not create or replace a task incarnation. Slots and resources are retained; there is no reuse or allocator.

## Entry and delegation

Capture takes the original raw160, a112-byte hardware-observation root and authority1408. It accepts only a settled selected RUNNING task. It compares the actual-entry data with the protected CR3, TSS.RSP0/IST1, TR and GS binding, raw frame address at syscall_top−160 and callback RSP at syscall_top−224. IF and DF must be clear in the kernel observation. It checks original RCX/R11 bindings and all default frame geometry before incrementing the full64-bit serial and saving all160 bytes.

**These ordinary comparisons do not authenticate hardware observations.** Only fixed privileged capture instructions, protected roots and exact transport in a future image can supply that provenance. This component deliberately accepts only zero FS/GS selectors and zero user bases. It does not reinterpret TLS103's fixed init slot/incarnation/image epoch as a scheduler identity, and does not support a task switch after arbitrary TLS SET.

Dispatch requires captured action6. It routes the existing identity/yield/wait/exit subset. Every other syscall becomes delegate action8 without changing saved RAX; it is intended to run the existing original runtime graph. The separate legacy-finish entry accepts only original bridge0 and a complete raw frame whose152 non-RAX bytes still match. It publishes only the normal RAX result and restores settled return eligibility. Original nonzero u32 bridge status is propagated with zero extension and no authority writes. An exec success that replaces the frame is not supported by this boundary.

## Exit and wait are separate phases

Exit begin marks the selected task EXITING and clears its runnable bit **before** original FD cleanup. Action3 requests the unchanged runtime bridge. No saved frame is returnable while cleanup is outstanding.

Cleanup finish takes the exact original process32 and original u32 bridge result. It requires bridge16 and all four words: success state1, the saved exit argument's low8, the saved syscall number's low32 equal to60 or231, and zero cleanup result. Bridge18 never becomes a normal event. Only after this check does the unchanged terminal publisher execute. Child publication leaves zombie state and action4; it does not select or restore the parent.

Wake then reuses the original raw wait planner and terminal consumer against the new ledger epoch. An armed parent is completed once, receives at most four status bytes in the admitted parent page, and has its saved RAX/continuation selected. An unarmed parent is selected while the child's waitable event remains. PENDING had previously stored the parent continuation and selected the child without manufacturing a completed blocking return. Repeated consume remains governed by original freshness checks and ECHILD behavior.

Parent exit is deliberately limited to the state after child reap. Other parent-exit requests get the component's scope refusal, not a claim of general Linux reparenting or exit semantics. Successful final parent cleanup records stopped/halt action2. Every cleanup/wake failure requires the caller to fail-stop without retry, restore, reclamation or reuse. Earlier shape/admission refusals preserve all roots; a refusal after an original provider call may retain that provider's documented effects.

## Actual return remains an architecture obligation

The selected-frame entry returns authority_address+320 or+480 only for a settled RUNNING logical destination. It rejects captured, delegated, exiting, published and stopped phases. A selected logical record is not proof that hardware already switched.

The original syscall-capture object already validates the callback's RAX-selected160-byte frame before restoring registers, SWAPGS and IRET. That whole object can remain. The future caller must first bind the actual destination CR3/TSS/GS/TLS, both process contexts and the loaded saved frame; the current unconditional captured_frame reload and single-process halt path must be separately versioned. No shared runtime98/103 source is changed here.

## Small ordinary qualification plan

Use the existing released disjoint compiler; double compile the new caller with empty PATH and keep both original provider objects byte-for-byte. The actual compiled graph contains3 objects/16 ABI records/4 external relocations at unchanged cap24, with7 new and5 preserved exports. All6 empty-PATH compilations formed3 identical pairs. The complete ordered ordinary ABI metadata is5216bytes; both original provider objects were preserved byte-for-byte.

Before any subject call, validate complete source/ABI closure, raw metadata, relocations and complete object-to-linked text; measure every new export with the unchanged static stack analyzer. Required standalone bytes remain3×(8+measured export bound)+4096≤65536. All12 export bounds passed that fixed rule. The largest measured export was dispatch:16584bytes, giving3×(16584+8)+4096=53872bytes against65536. The new subject library was linked and statically bound but never loaded with CDLL or called; original released compiler/gate loaders retained their own established behavior. A compile-only result grants no behavior credit.

The normal-buffer host campaign should then compare complete config/frames/authority/hardware/process/page roots and allocation guards. Cover malformed declared lengths using sufficiently large legitimate allocations; default GPR placement; identical virtual user addresses under distinct protected CR3 values; arbitrary valid user RSP alignment; full64 incarnation/serial boundaries; wrong or stale entry observations; exact binding overlap/end checks; WNOHANG, PENDING, publish, wake, repeated ECHILD;16 versus18 cleanup; full-u32 failures; unsupported delegation; and all152 unchanged legacy frame bytes. Model supplied cleanup and hardware records remain controlled input data, not observations that real privileged code ran.

Use actual original wait providers for the ordinary chain. Trace each call and replay its full roots. Do not run a privileged bridge on the host or credit controlled external-completion records as original bridge execution. No new fault, protection, invalid-pointer or modified-machine-code execution is part of this plan.

Before any real runtime claim, prove the complete new image under fixed boot65536, fault16384, syscall262144 and IRQ262144 reservations and3×+4096 margins. Neither the old pair's standalone58480 nor any previous whole-image bound can substitute. The first source exposes no PIT-entry method; PIC/PIT service may remain the existing non-scheduling path until an independently bound IRQ integration is implemented.

The ABI contains exact layouts, source derivation hashes and the preserved provider object identities. Twelve private functions are exact source-preserving renames from the qualified owner, seven have explicit default-frame/state changes, and seventeen are new boundary functions. The graph and standalone stack numbers above are actual compile-only observations. Ordinary behavior, hardware provenance, complete-image stacks and default-runtime execution remain pending. Updating this documentation creates a new source-closure identity; a future behavior candidate must freshly build and verify its own report, rather than relabel the original3d70 report.
