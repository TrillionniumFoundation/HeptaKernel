# Conditional f12 post-CAS tail relation

This checker has a deliberately small semantic boundary: the 27 saved instructions in .text [24887,24993) and [25033,25073), 146 bytes altogether. The 40-byte invalid/65 path between those intervals belongs to the separate pre-LOCK work. LOCK CMPXCHG at 24882 is bound to the exact original bytes and written primitive contract; it is never transferred by this checker.

The fixed whole module is `d4de068775008199b30699cd89f756220d5b8f6a`, the whole object is `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`, and the complete f12 source is `d2ca96708288209b36773c066e6fdb644f098555`. The new tail method consumes the successful original suffix data report `41bd52e64be6e57bed3a7c5638d7fb197ed90bf8`, its complete original `26e5b0` execution record, stdout and empty stderr. The seven input files total 958,650 bytes.

## Exact conditional statement

Let q and e be arbitrary 64-bit bit patterns. At entry 24887, assume RAX=q, RBP=P, RSP=P-2224, qword[P-1552]=e, qword[P-8]=O, qword[P]=BP0 and qword[P+8]=RA0. Here O is the saved external result pointer. Assume the fixed normal primitive contract, valid normal instruction/memory behavior, and the complete physical separation and ownership conditions below.

For a normal completed tail, q=e leads to a qword result 0 written through O, after the existing MFENCE completes normally. The complementary case q!=e leads to qword result 66, without visiting MFENCE. Both paths restore BP0 and consume the saved incoming return address RA0; the resulting stack pointer is P+16. These are logical internal result-vector returns, not a new external C ABI qualification.

The two symbolic classes cover every q/e pair. No numeric representatives, CPU inputs or target executions are used. If CAS commits and a later instruction faults or a return condition fails, no normal return or automatic rollback is asserted.

## Source and machine value chain

The complete HIA function is parsed as data. Its 102 unique declarations establish the fixed 16-byte SSA spacing from RBP-32. The excluded invalid block still contributes its `bad` declaration to the numbering.

| Source value | Relative qword slot |
|---|---:|
| afterword, expected e | -1552 |
| restored, desired d | -1568 |
| seen | -1584 |
| same | -1600 |
| result | -1616 |
| bad, excluded path | -1632 |
| retry | -1648 |

RBP-8 separately saves the output pointer. No source value or independent control meaning is assigned to the padding containing RBP-16.

The first store records the full returned RAX=q in seen. The subsequent load retrieves e from its preserved source slot. CMP at 24908 defines ZF from q=e. SETE writes only AL; its old high 56 bits are retained in the symbolic expression. MOVZX at 24914 extends AL into EAX, whose architectural write clears the upper 32 bits, leaving the complete RAX value 0 or 1. The model represents a boolean word as exactly 1 when its predicate holds, and 0 otherwise; replacing and extracting the low byte preserve that expression.

TEST at 24931 then defines ZF again from whether this normalized word is zero. JE at 24934 consumes that new definition. The only two flag read sites are SETE 24911 from CMP 24908 and JE 24934 from TEST 24931. All six incoming CAS flags start UNKNOWN. A synthetic attempt to use SETE before either fresh definition must be refused.

## Memory and normal-completion premises

The primitive premise is the fixed written contract `522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65`, whose status remains `CONDITIONAL_NORMAL_PRIMITIVE_CONTRACT_DRAFT`. It is not runtime admission. It supplies q as the value at that particular event; q is not assumed equal to before, to entry memory, or to the cell's value when this function returns.

The complete caller/helper activation remains [P-4432,P+16), including both control qwords. The shared atomic cell must be physically disjoint from that complete activation, code, arguments, external result bytes and other private proof-owned cells. Input/output regions retain the preproof's stronger isolation from the full activation and code. Valid lifetimes, translations, normal accesses, permissions and absence of private-state interference remain premises. Different virtual addresses do not establish physical separation.

The symbolic memory begins with only e, O and the two saved controls. It does not initialize padding or unrelated local cells. Each covered read must obtain an explicit initial premise or an earlier covered store. Private writes are confined to the source-derived seen/same/result/retry cells; the output store is tracked as a separate physically disjoint region under the stated premise. LEAVE explicitly reads [P,P+8); RET explicitly reads [P+8,P+16).

A normal success additionally requires the retained MFENCE's feature and completion conditions. The checker assigns no persistence, device, scheduler, IRQ, fairness or whole-protocol guarantee to it. It neither removes the fence nor concludes that S still contains the desired value. Other admitted actors may change S after the event.

The separate pre-LOCK proof must establish that its source afterword really equals e at the atomic boundary and that its output/control invariants are available. No actual pre-LOCK relation is adopted by this checker. An eventual composition must bind that original result independently and retain every environmental premise.

## Data and mathematical checking boundary

Whole file identities bind all input data. JSON integers use exact Python integers; any floating timing metadata is parsed as Decimal and emitted only as an uninterpreted metadata value. No input source is imported or executed.

The 27 rich records are compared with narrow byte-field descriptions and the full original object. These descriptions validate operand sizes, register aliases, displacement/relative targets, flags and explicit return effects. The old decoder is not imported or called. The new relation covers 28 normal graph edges, including both explicit RET endpoints. CAS is outside the transfer domain.

The symbolic rules use equality, low-byte replacement/extraction, zero extension and two complementary predicates. They are a finite relation checker with a reviewable semantic basis, not a proof of arbitrary x86 programs or a second general ISA engine. Non-ZF arithmetic flags can remain opaque where no selected consumer reads them.

Six finite refusal controls are planned: wrong SETE parent, missing MOVZX high-zero metadata, wrong expected-value slot, incorrect rel32 target, wrong MFENCE flags, and attempted consumption of forgotten CAS flags. Their success must be established by the original first run; the source and AST-only stage does not count as their execution.

A successful result also requires the original checker process to exit zero, complete stderr preservation, no authoritative failure marker, and full input/source/output postreads. The original input decoder's successful terminal is bound separately; the two processes must not be conflated. Neither result constitutes actual target execution, concurrency testing, complete f12 runtime qualification, or Linux completeness.
