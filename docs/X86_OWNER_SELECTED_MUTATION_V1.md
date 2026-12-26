# Owner selection and mutation in one HIA entry

Status: static source candidate. The subject, compiler, VM, kernel and native code have not been executed. This component does not change the default runtime or any existing caller.

## Implemented boundary

The new entry is `f26(r:u64, prior:u64, held:u64, current:u64) -> u64`. Its four words are the actual immutable R80 registration address, the old physical owner generation, the exact already-held epoch token, and the current physical raw160 frame address. It returns the physical frame value read from the selected slot only after the mutation and postchecks succeed. All ordinary failures return zero.

The complete 80,191-byte f25 parent is Git `727763b5328ddfd92fbb1a9892d16e03154e43e4`. All 26 function bodies, including f25, remain byte-for-byte unchanged. The only whole-file edits append f26 to exports and append its body. The generated body has a reversible 31-span derivation from f25. The new source is 88,356 bytes, Git `5fd48d0d22791820616d90bac2c79e0609dba785`.

This closes a specific source boundary: the caller no longer supplies a free selected-frame scalar alongside the owner generation. Selection, the actual slot-word read, comparison with that saved word, take, and successful return now belong to one HIA entry. It does not establish physical ownership or a cross-address atomic transaction.

## Exact operation order

1. Check full u64 prior and held bounds; validate R80 with unchanged f20; require unchanged f23 quiet platform checks.
2. Observe the exact held epoch, then call old f4 with the old owner generation and actual registered slot cells.
3. Require f4's returned cell to equal the parity-derived destination cell. A zero/refused f4 result is never dereferenced.
4. Check the exact token again. Read the destination word with the existing `x86.atomic.cmpxchg64(dst, 0, 0)` operation.
5. Validate both full160 frame intervals with unchanged f9, then require source zero and destination equal to the saved selected word.
6. Under the same staged exact-token checks as f25, park current with f0, take selected with f1, and publish old-to-next owner with f3. A failed take follows the unchanged held-checked park-undo policy.
7. Check held, then owner/source/target in sequence, then held again. Only this success path reaches `ret(selected)`.

No selected pointer is reloaded for return. The full u64 value sampled in step 4 is carried unchanged through every success edge. A later destination change cannot replace the returned pointer; such a change remains an external stability violation.

The slot observation is a read-modify-write instruction, even when it changes no value. The epoch, registration and cell storage must have the permissions required by their actual operations. A zero word can incur a successful CAS of zero to zero. This is not a readonly-buffer interface.

## Registration and numeric geometry

R80 keeps the original ten-word registration layout: magic/version, epoch address, owner cell, slot0 cell, slot1 cell, logical IDs 0/1, and two stack tops. Owner is slot0+16 and slot1 is slot0+8. The registration is immutable after authentic f19 publication.

The full R80, E8, triad24 and both whole16,392-byte stack allocations must be pairwise disjoint. Each stack includes its low and high eight-byte guards. Frame addresses are positive and 16-byte aligned, with the full160 bytes inside `[top-16376, top)`. All registered pointer intervals obey the existing one-GiB geometry. No fields are narrowed to low32.

Even old generation selects slot1 and parks into slot0; odd old generation selects slot0 and parks into slot1. The generation and lease epoch are independent identities. Prior is at most U64_MAX-2; the successful successor is prior+1. Held is odd and in 3..U64_MAX-2. This entry neither acquires, releases, resets nor advances the lease.

## Failure and lifetime contract

Zero is a quarantine result, not an errno or a zero-write promise. It can occur before park, after a completed park/undo, with a partially transferred pair of slots, or after this call has successfully published the next owner and a later postcheck fails. The caller must preserve the state and permanently isolate this transaction. It must not infer permission to retry, release, clear a cell, reset an epoch, roll back generation or reclaim storage.

The reference model retains an `internal_cause_u64` diagnostic to distinguish these paths. That field is not the HIA return value. Hardware faults are also not converted into zero by a hidden exception handler.

The finite counterexamples preserve the known limitations:

- An uncooperative writer can alter another address after it was sampled; the postchecks do not create a single atomic owner/slot snapshot.
- An epoch change between its check and a different-address operation is not prevented by this protocol. A forbidden epoch reset can hide that loss.
- A destination change after the final checks does not change the already-saved return value.
- Neither a nonzero pointer nor registration magic proves that the frame was captured from that physical address, remains owned, or is safe for IRET.
- Old direct f0-f4 callers, another CPU, NMI and DMA are not excluded merely by introducing this entry.

The caller must own and stabilize the actual mappings and allocations, establish R80/E8 using the legitimate owner protocol, ensure every cooperating writer participates, and retain the exact token and frame lifetime through the real terminal boundary. Stale raw addresses require a separate lifetime solution.

## Caller and terminal separation

The original e018 assembly caller and the isolated single-handoff source `78fabab52426d99c9718299436224f2d55c41bc1` remain unchanged. A future reviewed callsite can replace its separate f4, selected-cell load and f25 sequence with f26. This deliverable does not install that callsite.

The existing caller's held-token-through-callback-RET policy still lacks an IRET completion/reclamation hook. The terminal continues to read saved frame data after callback return, including the final IRET fields. No release placement is added here. The kernel CS24/SS16 contract is not converted into the user CS67/SS59 contract, and no A1960/Q304/B464 producer is invented.

## Static resource result and source syntax

The profile remains `hepta.hia.program.kernel-tlb.v1 selfhost_elf`. Every opcode is already present in the frozen parent. The new entry has 29 blocks, 139 static instructions including terminators, at most12 instructions per block, at most10 block-parameter words, and four public argument words.

The call closure is f26 plus f0, f1, f3, f4, f5, f6, f7, f9, f10, f18, f20 and f23. It does not call f25, f2, capture, registration initialization, acquisition or release. Its deepest path is f26→f20→f18→f5/f6: four frames. A caller must not add an outer HIA wrapper.

The conservative expansion counts every block and both sides of acyclic branches, including each complete callee. Its bound is 1,132 instructions and183 blocks, within the unchanged65,536/8,192 budgets. This is an upper bound, not an attained path. The source remains below131,072 bytes and the real16-word compiler ceiling.

The unchanged old f2 start block has66 instructions. It is outside the new closure and is explicitly retained. No whole-file ordinary VM/parser qualification is claimed, and no VM limit was increased to conceal that incompatibility.

## Reproducible finite data

The 380 inputs preserve all314 parent cases, recording the removed selected scalar rather than silently dropping provenance. The281 old stable inputs and49 new stable inputs are compared against an independent conjunction and sorted-interval specification. The33 original interference expectations are retained, projected to the new public return. Seventeen new explicit event cases cover selected-word reading, full64-bit words, token gaps, stale selection and postcheck races.

There are157 nonzero and173 zero stable outcomes. Across all cases, including counterexamples that deliberately violate external obligations, there are165 frame returns and215 zero returns. These counts are pure mathematical model observations. They are not HIA or hardware execution results.

The complete generator, local and whole inverse, static shape checker, independent specification, event reference, cases and full data results are immutable Git artifacts in the finite review index. Source identity checks and event-model checks remain distinct from future execution qualification.
