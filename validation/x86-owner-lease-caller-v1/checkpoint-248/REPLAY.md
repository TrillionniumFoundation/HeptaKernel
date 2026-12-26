# Checkpoint 248: concrete caller registration and one handoff

The isolated actual GNU assembly caller binds HIA f19 to real R80, E8, triad and stack-top symbols. It acquires exactly epoch2 to3 before owner observation, uses old f4 to select a cell, dereferences that cell separately to obtain a physical frame, and uses f25 for park/take/publication. Any nonzero status quarantines partial state. Timer EOI has its own status. The lease remains held across callback RET; a later callback quarantines before another acquisition or owner-triad read.

## Replay

Verify every complete mapped input identity. Author index dc1de9b65fc9635304ca5523ce46432a9e62b560 gives21 inputs for reviewOwnerLeaseCaller(T,I); independent index bf71de8d5a36e734287c375dfd6536b361fd280e gives31 for independentOwnerLeaseCallerReview(T,I). Compare the entire I.canonical(result) with the complete expected body. Root matched1,550 author and3,638 independent checks. Independent code never executes the author's reference, checker, mutation model or case builder.

The complete five-span inverse restores the original actual caller. All original BSS offsets remain;192 added bytes give66,280 total and77 nonoverlapping allocations. All752 conditional linker bases are checked. These are static address calculations, not observed loader mappings. The HIA closure depths for f19/f21/f4/f25 remain3/4/1/4 and existing limits are unchanged.

## Corrected reference and retained history

The original model overwrote owner last_status with EOI's return, while assembly writes a separate eoi_status. The corrected package keeps all63 inputs, changes exactly three old last_status values to0 and adds separate EOI outputs. Source remains unchanged. Old cases/results/index/final, correction inverses, diagnostics and both complete new results are retained. The independent review also covers512 latch combinations and192 generation values. Runtime-reset losses of old raw GET replies remain explicit gaps; later reads do not recreate old ACKs.

## Terminal boundary

The real terminal performs further checks and stack activity after callback RET, then pops fifteen registers and executes IRETQ. No completion hook exists. This source therefore marks the handoff pending, retains the lease and quarantines later transactions. It does not qualify sustained scheduling, safe release, reclamation, physical allocation/stack ownership, native ABI execution or default integration. Kernel CS24/SS16 remain distinct from user CS67/SS59; no A1960/Q producer or user-frame bridge is supplied. Original caller, HIA code, terminal and default build paths remain unchanged. Full details are in the canonical ABI, link contract and docs/X86_OWNER_LEASE_CALLER_V1.md.
