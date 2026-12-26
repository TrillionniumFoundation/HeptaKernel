# Checkpoint 247: cooperating owner mutation

The canonical HIA source adds f25(R80, prior, held, current physical frame, selected physical frame) -> u64 status while retaining all twenty-five parent functions. It validates registration and the exact held token, derives the old-generation selection, calls the unchanged park/take primitives, and publishes owner only after successful transfer. It rechecks the token around each mutating phase. No automatic lease release is present.

## Outcomes and recovery

Status 0 means this call published prior to prior+1 and passed sequential postchecks. These checks are not an atomic snapshot of several addresses and do not prove stability after return. Status 6, 9 or 11 means this call did not successfully park, or successfully undid its park and checked the held token; unrelated writers may still have changed state. Status 13 means this call parked but did not successfully publish owner, including incomplete rollback or token-loss cases. External owner publication may already exist. Status 14 means this call published owner before a later failed check. Never roll generation back or treat 13/14 as ordinary refusal.

## Exact review replay

All full bodies, indices, results and original acquisition records are mapped by role and Git identity in row-map.json. Verify each complete byte count, SHA256 and Git blob before replay. The author index 4d24fd0e34b6eb8086df0f56d179c4545593c517 specifies twenty ordered inputs for reviewOwnerLeasedMutation(T,I). The independent index 8d5f991c6658665079a87bb7b8ae645b15227660 specifies thirteen inputs for independentOwnerLeasedMutationReview(T,I). Compare the entire I.canonical(result) with the corresponding complete expected result.

Both root replays passed before the runtime reset and their immutable root qualifications were recovered afterward without repeating the checks. The author review passed 5,109 checks plus 14,710 shape checks. The independent review passed 6,151, including thirty-six control paths, 2,580 stable probes and 572 scheduled interference probes. The supplied fixture contains 314 scenarios: 281 stable, 28 interference and five external counterexamples. Independent witnesses retain successful sequential observations followed by external owner/source/token changes.

The new function uses five parameter words, twenty-seven blocks and 132 static IR lines, with at most twelve nonterminal instructions per new block. Its complete bound is 1,125 instructions, 181 blocks and four active frames. The original f2 block with sixty-six instructions is preserved outside this closure; whole-file ordinary VM compatibility is not claimed.

## Integration boundary

The old actual caller and default runtime remain unchanged. This source candidate has not executed as HIA, VM, compiler output, native code or a guest. Physical registration ownership, live frame lifetime, legacy-writer/NMI/SMP/DMA cooperation, real caller connection, and final release-to-IRET behavior still require implementation and qualification. A separate caller candidate is being reviewed against the actual kernel-frame contract.
