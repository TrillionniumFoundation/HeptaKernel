# Three fixed selector CALL sites: source and internal ABI connection

## Observed result

The final new data method completed with STATIC_CALLSITE_BINDING_PASS_UNDER_ENTRY_AND_MEMORY_PRECONDITIONS. The original terminal is 9451be, exit 0; stdout is 440 bytes and stderr is empty. [actual-03/callsite-result.json](actual-03/callsite-result.json) is the complete result: Git e37934c7f9205f8322307a1d0319294975a1342c, 1,285,568 bytes. The executed method is 4bcef4112950ee5d94c5228655cdf70ff314e0e7, 38,556 bytes.

This connects three source call statements, exact E8 instructions, actual qword argument/result transfers and complete affine stack ranges. It does not prove that earlier caller computations produced the expected source values. That caller-value invariant remains an explicit premise.

No old analyzer, decoder, project method, compiler, object, native unit or guest was executed. The new method performs fixed-file reads, source parsing, finite byte decoding and static dataflow bookkeeping; it does not simulate concrete CPU inputs.

## Fixed inputs

[inputs.json](inputs.json) supplies complete byte/SHA-256/Git identities, original paths and read/postread receipts for all nine inputs, including the method. Every complete input was unchanged after inspection.

The new object is ee8035b0ebab314f02a2bfa7f262f80721dd24bd and the new whole source is d4de068775008199b30699cd89f756220d5b8f6a. The old object/source, complete 656,037-byte listing and original frame report remain preserved in the data archive fixed by READY a095bdc6593562025f5b7b0d10a79ce0f0a6ff2e. The new object and complete helper relation are preserved by READY d09609b0d462d37b63f44fadb4673b247d2a47b9. The manifest identifies the exact archive/base64 paths; no stored method is imported or run.

All 72,470 original text bytes are checked against the saved listing's 12,069 raw instruction records. Across the entire old/new objects, exactly twelve bytes differ: three four-byte CALL displacements. Each new target is independently calculated as text offset 70373, the f38 entry established by the complete helper correspondence result 3936f807a7b4217057fb47cd8006eef3a29215f6 and its original successful terminal.

Changing only these three source targets back to f13/f13/f27 reconstructs the entire old source. The other object bytes, including f38/f39, are unchanged. A shared byte substring is not used as an entry or source-binding substitute.

## Exact mappings

Offsets below are relative to the caller's RBP, denoted P.

| Caller/block | CALL offset | Source arguments and slots | ABI argument slots | Return temporary | Result slot |
| --- | ---: | --- | --- | ---: | ---: |
| f12.choose | 23659 | cmask −928; cnum −880; ccur −896 | −2224, −2208, −2192 | −1712 | pick −976 |
| f10.preempt | 27047 | bits −960; realn −928; pc −880 | −1808, −1792, −1776 | −1296 | pick −976 |
| f31.choose | 57738 | cb −528; cn −544; cd −560 | −1584, −1568, −1552 | −1072 | pick −640 |

Each call window has eleven instructions: six qword MOVs, two LEAs, one CALL and two qword result MOVs. All three windows total 33 instructions and 225 bytes. Three input cells carry 24 payload bytes at 16-byte stride. Their convex hull is 40 bytes; the 16 padding bytes are not claimed initialized or read. The return transfer is eight bytes.

## Checked relations

The new restricted decoder independently covers all three caller intervals: f12 has 505 instructions, f10 400 and f31 331, totaling 1,236. It derives lengths, operand widths/locations, relevant GPR writes and direct control flow from raw bytes, then compares the results with the saved listing. This is an ABI/register-write/control projection, not complete semantics for every caller instruction.

The normal predecessor graph for each target CALL checks the saved-BP/frame-allocation prologue, excludes prologue reentry, and rejects later RBP/RSP changes, earlier CALLs or frame destruction on any path reaching that CALL. The final fields say at_call_RBP_equal_P and at_call_RSP_equal_P_minus_F. They do not assign that final RSP value to the initial prologue instructions.

Complete incoming source edges are matched to actual two-phase copies: f12.check→choose has seven parameters, f10.runningmode→preempt five, and f31.start→choose seven. All nineteen parameters and 76 MOVs are retained. Every one of the 7/5/7 scratch cells is explicitly disjoint from all SSA cells, the return temporary, saved output/control cells and other scratch cells. Direct branches cannot enter a copy interior or skip into the call/reload window.

Inside f10.preempt the four pre-call assignments are also related to machine expressions: constant one, wrapping pn−1, the low-32-bit mask and pw & mask. The other two selected blocks begin with the CALL. Earlier predecessor values are not derived here. Slot labels follow the complete fixed source declaration order and are checked against actual operands; labels alone do not prove upstream values.

The source interface is f38(ready:u64,count:u64,current:u64)→u64 with effects(trap). Caller argument/result types and effect inclusion are checked. The bound helper certificate supplies the exact entry, stride, normalized qword result and conditional normal-return relation.

## Complete activation geometry

At the CALL, RSP=P−F. The helper's RBP is B=P−F−16. Its complete transitive activation [B−2192,B+16), including nested f39 controls and locals, becomes [P−F−2208,P−F).

| Caller | Allocation F | Complete child interval relative to P |
| --- | ---: | --- |
| f12 | 2224 | [−4432,−2224) |
| f10 | 1808 | [−4016,−1808) |
| f31 | 1584 | [−3792,−1584) |

All three caller saved-BP cells are [0,8) and incoming return cells [8,16). Relative to f38's BP, argument cells are [16,24), [32,40), [48,56), and result [528,536). They do not intersect the helper activation [−2192,16).

The report separately accounts for the outer CALL return, saved caller BP, f38 locals, inner CALL return, f39 saved BP and f39 locals. Read-only return cells are protected, not just writes. Every source cell, actual argument cell, return temporary and caller control cell is numerically disjoint from the complete child region.

Physical interpretation remains conditional: no address wrap, valid lifetimes, normally accessible mappings, nonaliasing of active qwords including through another mapping, intact code/control state, normal near return, CET shadow stack disabled and no asynchronous interference. The caller probe and the two helper probes are three real reads requiring accessibility; this check did not observe their actual mappings.

## Original executions and review changes

[original-executions.json](original-executions.json) contains exact commands, all original terminal records and complete streams. [method-source-relations.json](method-source-relations.json) retains full-source forward/inverse transformations.

1. Method ad3d4929 first ran as 56f549, exit 1. It rejected unsupported F6 C2 07 at text offset 24861, a post-CALL byte TEST for address alignment. The complete source and failure are retained in actual-01; no complete PASS was emitted.
2. Method c4835688 added the precise low-byte register TEST form and first ran in fresh data-02 as 142f8e, exit 0. Its complete result 44265e1a4f026d059c075b85d77b5d89f497219a remains unchanged.
3. Final method 4bcef411 makes the full phi-scratch separation explicit and labels stack state at the CALL accurately. Its first fresh data-03 invocation is 9451be, exit 0. This is the current evidence.

The prior method's consecutive SSA slots and return-temporary exclusion already implied scratch separation for the fixed input. Review did not establish a binary overlap defect; the final method states the obligation directly. No prior result or terminal was overwritten or reassigned.

## Remaining boundary

Acceptance requires the correct caller entry, normal arrival at the specified CALL and the annotated source-value invariant at the predecessor block. It does not establish whole-caller refinement, that arbitrary inputs reach the CALL without a checked-shift trap, or concrete memory ownership, stack guards, CAS, IRQ, concurrency or rollback behavior.

The ABI accepts a possible helper return of 65. This packet does not classify all three callsites as necessarily satisfying the selector's valid-input domain. Source guard reasoning and complete prefix-value correspondence require separate evidence.

No production HIA, test, runtime path or Git ref is changed by this packet.
