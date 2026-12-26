# Consumed task-slot reincarnation, source candidate v1

This candidate adds one ordinary HIA entry in `src/task_terminal_slot_rearm_v1.hepta`. It addresses a specific interface gap in the unchanged terminal/wait provider: the original four exports retain a consumed child record and cannot initialize the next incarnation of that logical slot. The original documentation explicitly requires a separate quiescence and fresh-incarnation contract before reuse.

The baseline is HeptaKernel commit `1e47d170fe0c77ca14e1ac8587d3d475e00a464a`. The original provider is Git blob `4e3b888353dc359f717af19304c7177f189d80a3`; its ABI is `8f58387d296d8013efe3cdc8336e96a2c5e209c8`. Those files, the existing wait/wake owners, selected-return paths, resource providers, harnesses, and default targets are unchanged. This is an additive logical operation, not a claim that the original provider violated its documented contract.

## Authority and physical lifetime

The caller must retain exclusive serialized ownership of the complete ledger and all three allocated roots. Every mutable root must be disjoint from every other root. The caller must authenticate the parent and consumed child, retain any needed terminal/accounting record, finish physical resource teardown, and establish quiescence of old continuations, frames, mappings, and outstanding users before using this operation as part of task reuse.

No request field, consumption epoch, or success code proves those external facts. This routine has no allocator, hardware pointer, frame, address-space, scheduler, wakeup, or physical-release interface. The reply is a kernel-private logical receipt. It must not be accepted as a cleanup certificate.

In particular, a 128-byte ledger embedded in the 1,408-byte TLS authority or the 336-byte wait4/rusage live root cannot be rearmed in isolation and then treated as a coherent larger owner. Those containers have additional child identity, phase, frame, transfer, accounting, and lifetime bindings. Their producers and consumers need a separate integration change. This candidate leaves them untouched.

## Exact entry

`native_task_consumed_slot_rearm_v1(request:readbuf, ledger:mutbuf, reply:mutbuf) -> u64` takes exactly 64, 128, and 32 bytes. It uses six physical argument words and ordinary read/write/trap effects. There are no imports or privileged operations.

The request is eight little-endian u64 words:

| Offset | Field |
| --- | --- |
| 0 | Version 1 |
| 8 | Expected current registry epoch |
| 16, 24 | Exact parent PID and incarnation |
| 32, 40 | Exact consumed child PID and incarnation |
| 48 | New child PID |
| 56 | Reserved zero |

All PIDs are compared at full u64 width and must be in 1 through INT_MAX. The new PID may equal the consumed PID, but must differ from the parent PID. Expected epoch and both incarnations must be nonzero. No caller-selected new incarnation is accepted: the owner computes the successor.

The complete original `tw_ledger_valid`, `tw_zero`, `tw_read`, `tw_mut_word`, and `tw_write` bodies are retained byte for byte in the new standalone object. Thus the ledger's magic, layout, independent-leader policy, original event encoding, and canonical state rules are unchanged.

Admission order is shapes, request format, canonical ledger, five exact expected fields, CONSUMED state, and counter headroom. Every refusal occurs before a store. The readonly ledger loan ends before mutation.

| Component result | Meaning |
| --- | --- |
| 0 | Logical reincarnation committed |
| -22 | Incorrect root size or request format |
| -5 | Noncanonical ledger |
| -11 | Stale epoch, parent identity, or consumed-child identity |
| -114 | Matching canonical child is not CONSUMED |
| -75 | Epoch headroom or incarnation exhausted |

Values are returned at full u64 width. Error precedence is part of the contract.

## Transition and replay safety

Success increments the registry epoch and child incarnation by one, installs the requested PID and matching TGID, retains the parent linkage, changes CONSUMED to LIVE, and clears the old status, event epoch, consumption epoch, and terminal kind. It writes the ledger registry epoch after the other ledger fields. This ordering does not make the multi-byte operation atomic or crash-safe.

The reply contains new PID, new incarnation, new registry epoch, and the previous consumption epoch. All 32 bytes are replaced on success. Every refusal preserves both mutable roots completely, including any old reply.

An exact replay fails the epoch check. Updating only the expected epoch still fails the old child incarnation check. Alternating between two PIDs cannot recreate an earlier handle because incarnation increases across PID changes. A saved old wait plan also embeds the old complete ledger and epoch; it cannot be revalidated against the new LIVE ledger.

An incarnation at UINT64_MAX cannot be rearmed. The registry requires at least three remaining increments: one for this transition, one for a subsequent original normal-terminal publication, and one for its consumption. At MAX-3, those three transitions can end at MAX without wrapping. At MAX-2 or above, rearm refuses without changing the consumed record. This is admission headroom, not a reservation against unrelated later registry mutations.

## Static validation and remaining qualification

The deterministic author is `tools/author_task_terminal_slot_rearm_v1.js`. The complete donor-to-candidate whole-file inverse is evidence for this new absent path; it is not an instruction to replace the original terminal/wait source. The five preserved helper identities are listed separately.

`tests/task_terminal_slot_rearm_v1_model.js` contains independent byte-buffer and record-state formulations. `tests/test_task_terminal_slot_rearm_v1_static.js` binds the generated source, whole inverse, all helper bodies, typed branches/calls, SSA dominance, exact guards, and complete ordered store expressions. It then compares the two data models on 535 targeted cases, including full-width values above 2^53, every request/ledger byte's high-bit mutation, incorrect root sizes, state and error precedence, same-PID reuse, alternating-PID histories, stale handles, and both exhaustion boundaries.

The static result has 4,724 checks, with 144 model admissions and 391 model refusals. These counts describe JavaScript source analysis and mathematical buffer models. They are not HIA, VM, compiler, native, guest, or runtime executions. The candidate has seven functions, 42 blocks, 348 non-terminator instructions, at most six physical parameters, and four source call frames. Native whole-object admission and stack reservation remain unmeasured.

No existing compiler limit, runtime budget, privileged/default/native/guest harness, or historical refusal is altered. The candidate remains UNEXECUTED until a separate authorized qualification of these exact bytes.
