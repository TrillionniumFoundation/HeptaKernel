# Cooperating owner mutation under an exact held epoch

Status: **unexecuted HIA source candidate**. This is a separate component. The frozen registration/lease source `cbf9493201e48f6e390097bbd1f1c2ea8514b888`, original owner, actual caller, default runtime, compiler and all existing VMs remain unchanged.

## Concrete implementation

`src/x86_owner_leased_mutation_v1.hepta` retains all 25 parent function bodies byte for byte and adds only `f25`. The export line and appended function are the two complete reversible changes. Source identity: `727763b5328ddfd92fbb1a9892d16e03154e43e4` (80,191 bytes).

The new entry takes five full u64 words:

`f25(registration_R80, old_generation, exact_held_epoch, current_physical_frame, selected_physical_frame) -> status`

It performs actual HIA calls to the existing park, take and publication primitives. It does not return a frame address, construct another plan, execute a VM, acquire/release an epoch, or claim physical ownership.

From the immutable registration it derives the epoch and owner cell, both physical slot cells and both actual stack tops. Even **old** generation means source slot0 and target slot1. Odd old generation means source slot1 and target slot0. The original f4 result is a **cell address**; the selected argument is the **frame pointer previously read from that cell**. Neither is the Q304 logical image frame address.

## Actual source ancestry and order

The complete original owner is `12d96b77abf8df12e00cde4ab5b653dda228024f`. The complete actual caller is `e0186c31a62bdd4698a7b7db7b11160d94a7f8d4`. Its alias build is `601f81ccb19e5516617312efaae2ba6eaca1a3a5`:

| Old function | Actual alias | Operation |
| --- | --- | --- |
| f0 | hia_publish_frame | CAS source slot from zero to current frame |
| f1 | hia_consume_frame | CAS selected slot from expected frame to zero |
| f2 | hia_switch_frames | f0 park, then f1 take; source f1 rollback on take failure |
| f3 | hia_publish_owner | Check parked source and empty target, then exact owner CAS |
| f4 | hia_select_parked_slot | Check old generation and return its opposite slot cell |

The real successful caller order is f4(old), load the chosen cell into the cached selected frame, f2, f3, then eventual return of the cached frame. The fixture's extra negative calls are not mistaken for the successful path. A later literal f4 is an unrelated scheduler/timer symbol; the alias source above disambiguates it.

New f25 preserves the mutation order while placing exact held-token checks before each mutation call. It deliberately does **not** call original f2: its 66-instruction start block remains untouched and outside f25's closure. The original f0/f1/f3 guards, live hardware checks, CAS and fences remain their original full bodies.

## Guarded route

1. Check full-width generation and token domains. Validate the complete producer-created R80 through unchanged f20 and live IF=0/APIC mode/CPU0 through unchanged f23.
2. Sample the exact held epoch; call original f4 with old generation. Check complete, 16-aligned current and selected 160-byte frames in their derived stack windows. Require active slot zero and target slot equal to selected.
3. Recheck held; call original f0 to park current.
4. Recheck held; call original f1 to take selected. On refusal, only while held still matches, try original f1 to undo this call's park. Recheck held after a successful undo.
5. Recheck held; call original f3 to publish old generation plus one.
6. After publication, check held, owner/source/target, then held again. Return success only after these sequential checks.

Every f25 path is bounded and loop-free. Its callees are bounded and unchanged. There is no retry loop or automatic cleanup.

## Exact token and exhaustion

Held tokens are odd values 3 through 18446744073709551613. R16 must contain the **entire exact value**; high bits are never discarded. Parent f21 still defines fresh 0, initializer 1, first free 2, alternating free-even/held-odd, and permanently exhausted free 18446744073709551614. MAX is never issued. This entry never increments, releases, resets or reuses the epoch.

The caller's old owner generation must be at most 18446744073709551613. New publication is at most 18446744073709551614, which the original f4 can still consume. Original f3's MAX-1 to MAX behavior remains in its original body, but f25 refuses that boundary. A numeric token is a sequence number, not a secret or ownership capability.

## Full resource exclusions and effects

Unchanged f18/f20 require R80, epoch8, contiguous triad24, and both complete stack allocations to be pairwise disjoint. The reserved stack is [top-16384,top+8), including both 8-byte guards. Frame windows are [top-16376,top); current and selected frames are nonzero, 16-aligned and have all 160 bytes inside their corresponding windows. All numeric addresses stay below the existing 1 GiB ceiling. There is no widening of a previous domain.

Only owner/slot **values** can change in f25. Stack/frame bytes, guards, registration and epoch values are not changed. This does not mean readonly physical access: f7 and same-value CAS checks have actual read/modify/write effects and require mapped, resident, RW memory. A numeric bound or R.magic does not prove those properties.

No Q/out pointer is passed to f25. When separately calling parent f22, its unchanged f24/f17 checks still exclude Q304 and out624 from the complete guarded stack allocations and all other regions. Do not bypass those guards by treating this new entry as an output-buffer validator.

## Refusal and publication states

| Status | This call's owner publication | Required interpretation |
| --- | --- | --- |
| 0 | Completed | Sequential final checks succeeded. Under the cooperating-holder assumptions the tuple is source=current, target=0, owner=old+1, epoch=held. |
| 6 | None | Shape/platform refusal before a successful park, or the successful park was undone after a take returned6. |
| 9 | None | Stale token/owner/slots before change, failed park CAS, or a take refusal followed by successful undo and held recheck. |
| 11 | None | Original park rejected inactive IRQ, or take returned11 and undo later succeeded under restored platform conditions. |
| 13 | None | Successful park occurred, but token loss, failed rollback or failed publication left an uncommitted partial transaction. Even a completed undo can return13 when its final token check fails. Preserve and quarantine. |
| 14 | Completed | Original f3 returned success, but a subsequent held or tuple check failed. Never rewind owner generation or report an untouched refusal. Preserve and quarantine. |

Ordinary refusal does not promise that an **external actor** left all cells unchanged. It promises that this call never published the owner and either did not park successfully or completed its own park/undo pair. Same-value CAS writes are still effects. A hardware trap or nonreturn is not converted into one of these ordinary status values.

There is no automatic release, clear, reset, rollback of owner generation, reclamation or retry for statuses13/14. Original f3 has no normal refusal after a successful owner CAS; therefore its success is the boundary separating 13 from 14.

## What the lease does and does not establish

For the new cooperating protocol, the caller acquires through exact parent f21 and keeps the same held token across the call, with no release, reset or reentry. Every other participant must obey the same epoch discipline. These conditions make the successive old primitive calls a serialized protocol among those participants.

An epoch check and a later CAS of another cell are **not one atomic transaction**. The finite data includes five explicit counterexamples:

- A nonparticipant can release/change epoch between park's token sample and its slot CAS.
- It can change epoch immediately before owner CAS; publication is then real and the subsequent failure is14.
- It can change epoch after the last successful sample, so return0 is not a release-to-IRET stability proof.
- It can change owner after the last tuple checks.
- An unlawful epoch reset can hide loss. Parent f21 provides no such reset.

Legacy direct f0-f4 callers still exist and do not acquire this lease. NMI, SMP, DMA and other uncooperating writers are not excluded. No B.magic, tuple, status or ordinary record repairs those boundaries.

## Real caller integration remains separate

No current default or e018 assembly is patched in this deliverable. The concrete next route is to establish fresh owned R80/epoch using parent f19, acquire held before old generation/selection, retain the actual current and selected physical frames, then replace the successful f2/f3 pair by one **direct** f25 call with those same values.

If physical capture and the aggregate plan/gate/IRQ checks are involved, call f22 and those data entries separately under the same stable owner transaction. They cannot be nested around f25: f25 already has four HIA frames. The physical numeric plan result, logical gate result and selected cell must remain distinct and checked at their existing boundaries.

The old fixture lacks R/E storage and a verified safe release/handoff implementation. It also constructs kernel CS24/SS16 frames, not the user IRQ contract's CS67/SS59. There is still no authentic A1960/Q304 producer at this callsite and no proved linkage from its current physical frame to that logical state. Adding storage and selecting a release point without closing those conditions would falsely imply a usable return path, so this candidate stops at the concrete leased mutation entry. It is not connected to default runtime.

An actual owner must still supply genuine resource ownership, immutable registration and stale-pointer lifetime protection, a stable same-transaction A/Q/raw capture, participation/exclusion for all mutators, and frame lifetime through the terminal's own live post-callback revalidation and IRET.

## Static evidence and limits

The complete source is 80,191 bytes, below the unchanged 131,072-byte bound. It has 26 functions; all 25 parent bodies are unchanged. New f25 has 27 blocks, 132 static IR including terminators, at most12 instructions per block, 11 block-parameter words and five public u64 words. Its conservatively expanded upper bound is **1,125 IR /181 blocks /4 frames**, within 65,536/8,192/4 and the16-word parameter limit.

The old f2 start block still has66 instructions, and the ordinary component VM is not claimed to accept or execute this whole kernel-tlb source. No VM/parser/target/compiler limit is changed. No subject or privileged operation has run.

The finite data contains314 complete scenarios:281 stable,28 scheduled interference and5 external counterexamples. Stable outcomes use an independent predicate/whole-tuple specification; the event reference models mutable CAS order with coalesced immutable registration/hardware observations, not an HIA instruction trace. All full-width values are canonical decimal strings. Stable cases include140 accepts,111 shape/platform refusals and30 stale refusals. Interference cases explicitly cover park/take/rollback/publication/final-check boundaries and all six statuses.

The static checker verifies complete parent inversion, all actual source function bodies and opcode closure, SSA/types/edges/depth/cost, exact guard predecessors and return-state paths. Finite data agreement is not SOURCE execution, physical provenance or runtime qualification.

Canonical path observations are fixed to main244 `52cf3542f1dc3c13eb2b2f20fce4c7a645a6748b`. The seven new paths and applicable AGENTS files were actually absent at that snapshot. Only immutable Git objects were created; no tree, commit, branch, H file or process was changed.
