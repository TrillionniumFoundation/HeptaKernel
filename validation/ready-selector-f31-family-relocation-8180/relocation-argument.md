# Six fixed f31/helper layouts: conditional relocation argument

## Statement and evidence

The complete fixed f31 proof is result 65e5bfdeeba1a6ced8c4911daa83ca8c6545cc05, with revised-source original terminal cdb803, exit zero. It relates the 1,999-byte caller at [56698,58697) to its entire HIA source and composes helper result 3936f807a7b4217057fb47cd8006eef3a29215f6 for the 1,998-byte f38/f39 pair at [70373,72371). Every original machine and memory premise is retained.

Six-object observation a15b5e7883fc84c66d4225d1720b3b823c594941, original terminal c9bda0, establishes that all six complete f31/f38/f39 source triples are identical. Each complete caller has unchanged bytes and offsets except the signed operand of the sole CALL. Each complete helper pair is byte-identical at the following location.

| Module | Helper entry | Delta from reference |
| --- | ---: | ---: |
| `dispatch_compose` | 63502 | -6871 |
| `dispatch_failstop` | 66444 | -3929 |
| `frame_content` | 70911 | 538 |
| `restore_select` | 69505 | -868 |
| `stack_bounded_dispatch` | 70373 | 0 |
| `terminal_dispatch` | 65767 | -4606 |

Under the inherited normal-access, code-mapping, ownership, physical-separation and control-return premises, the complete fixed f31 refinement transfers to these six identified caller/helper slices. It relates the same two arbitrary u64 inputs to the same HIA value or matching checked-shift trap boundary. It includes the typed f38 call, nested f39 call, actual result reload and both caller epilogues.

The accompanying data checker checks finite byte/address/evidence premises. It does not execute an ISA semantics or mechanically prove the general relocation lemma. The following induction over the already admitted instruction forms is a separate argument, restricted in its application to the six pinned layouts.

## State and program-counter relation

Let delta be the selected helper entry minus 70373. Map a caller instruction offset o to o and a helper offset o to o+delta. The caller's final external return address remains the valid address supplied at entry.

Choose the same abstract code bias in the two program states. This relates two different states; it does not require both images in one simultaneous physical mapping. The program counter is code bias plus the corresponding offset. Each state's complete caller/helper slices require immutable executable mappings without address wrap.

All integer inputs, ordinary data cells, frame bases and data addresses initially agree. The relation permits a difference in an active return-control word only when its continuation lies in the moved helper. That word contains the mapped continuation in the second state.

The fixed profile has no explicit instruction-pointer register read and no RIP-relative or indexed data address. Its explicit memory operands use only the reviewed RBP, RSP, RDI, RSI and RDX forms. RBP-relative explicit accesses stay below saved BP and the incoming return word. RSP-relative explicit memory is only the stack probe, whose allocation geometry is established by the base proof. Argument/output pointers retain physical separation from the complete activation, including control words.

These premises are necessary. Byte equality alone would not support this argument for code that observes instruction addresses, reads a return word as data, uses a relocated literal pool or calls unaccounted external code.

## Local transition correspondence

A noncontrol instruction has unchanged bytes, operand widths and integer immediates. Related input states give it equal ordinary register and memory values and equal effective data addresses. The admitted instruction rule therefore gives corresponding written values and flags. This includes narrow writes, zero extension, OR and masked shifts. Undefined or forgotten flags remain subject to the base proof's consumption restrictions.

A normal stack probe reads the same frame-relative cell. The base proof treats its accessible value as arbitrary and establishes the later source relation without strengthening it. Relocation changes no probe address or data premise.

For a relative noncall branch, target = next-address + signed-displacement. Every such branch stays in its own slice. Within the caller neither address changes. Within the helper both addresses gain delta and the displacement stays identical. Thus target calculation commutes with the offset map. Related flags select corresponding conditional edges. The data checker recomputes every relative target from each selected object's actual bytes.

Normal fallthrough advances by the same instruction length within the corresponding slice. Complete contiguous raw-record coverage leaves no unchecked instruction gap or implicit edge into surrounding object code.

## Calls and return-control words

The outer CALL stays at 57738 and its normal continuation stays at 57743. Its signed operand is the only allowed caller change. The raw target in each selected object is the matching helper entry. CALL pushes the unchanged caller continuation and enters the mapped f38 entry.

The base f31 proof establishes the actual three u64 argument values. It composes the already proved same pure HIA f38 expression, retaining a full u64 result; it does not borrow the private f39 result's narrower u32 bound.

Inside the helper pair, the CALL at 71764, its continuation 71769 and f39 entry 71924 all move by delta. Its displacement bytes remain identical. The newly active nested return word contains the mapped continuation. Its cell address, saved BP, child frame and argument/result geometry remain unchanged.

The original proof protects all incoming and nested control words. The new structural predicates exclude explicit frame reads of incoming return words. The existing physical-separation premises prevent indirect aliases through argument or output pointers. The changed return word therefore does not enter the source-level result.

The f39 epilogue restores corresponding RBP/RSP and consumes the mapped nested return address. The f38 epilogue restores the caller frame/control and consumes the outer call's unchanged continuation. Both states rejoin at 57743. CET shadow stack remains disabled, as in the base proof.

After the call, the complete f31 proof forgets the other five modeled GPRs and the flags. Only the proved RBP/RSP restoration, normal control return and single parent result qword are used. The real post-call load is checked again. The argument does not assume volatile register or flag preservation.

## Completion and traps

After a normal call, or on a path bypassing it, all remaining caller bytes and offsets are unchanged. Source assignments, parallel block arguments, branch predicates, output storage and both LEAVE/RET epilogues retain the established relations. The normal source-level result is unchanged; f31 returns 0 or 65.

The f39 loop follows the same predicates and existing bounded progress relation. No new loop edge or arithmetic input is introduced, so the established termination argument transfers. This adds no termination claim for surrounding scheduler code.

Each UD2 remains a corresponding trap boundary. The complete proof deliberately retains possible checked-shift failure for arbitrary direct f31 inputs. No upstream topology guard is imported. Exception delivery, handlers and later execution remain outside the relation.

Inducting over local transitions, and using the fixed helper refinement at the typed call interface, yields the same source result or matched trap boundary. The base proof already establishes complete source block substitution, value storage and control restoration. This argument changes the code-location relation while preserving those data/interface facts.

## Retained premises and limits

The complete transitive activation is [-3792,16) relative to f31 RBP, including its incoming return [8,16), saved BP, locals and helper/provider activation. The helper's only parent result cell is [-1072,-1064). Return-control words, probes and argument/result cells retain their exact original disjoint geometry.

Every access must complete normally with canonical permitted mappings, valid lifetime, no address wrap and no platform/alignment fault. Distinct abstract regions remain physically isolated, including aliases through other virtual mappings. Entry supplies a valid normal return address. Immutable code, stable data ownership, no asynchronous interference, no reentrant or interior entry and the original x86-64 mode premises are retained.

The data checker establishes none of these runtime mappings or ownership properties. They are conditional premises. Its actual observation checks complete pinned bytes and saved records; it does not invoke old proofs, decoders, the compiler, an emulator or target code.

This application covers only the six exact caller/helper slices. It relates no surrounding object function and proves no general compiler correctness. The common source contract remains separately recorded; exact whole source-body identity carries it to these modules.

Entry reachability, scheduler/process behavior, CAS/IRQ/concurrency, boot, drivers, Linux ABI coverage and whole Linux compatibility remain open. All 17 whole-system gates remain open.
