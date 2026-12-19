# Fixed f12 source-to-machine relation up to the atomic instruction

The one new observation of checker `96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2` under observer `4717903655ee9823e6758738176a8eb7890d6c0d` completed with **CONDITIONAL_FIXED_F12_PRE_ATOMIC_REFINEMENT_PASS**. This package relates the exact f12 source and saved x86-64 bytes through the point immediately before LOCK CMPXCHG, and the pre-atomic invalid return. It does not transfer the atomic instruction or its continuation.

The original process was initial `21b5c0`, session `34689`, terminal `5e3dbb`, exit 0. Its complete stdout is 486 bytes; stderr is empty; no failure marker was present after termination. The process used a clear environment, Node with a 384 MiB old-space limit, and an external 60-second timeout with a 5-second termination grace. The observer measured 1,376,440,455 ns internally. No old proof, decoder, compiler, object, native unit or guest was invoked.

## Exact data and coverage

The full HIA source is `d4de068775008199b30699cd89f756220d5b8f6a` (85,613 bytes). The complete object is `ee8035b0ebab314f02a2bfa7f262f80721dd24bd` (73,120 bytes). Within that object's .text, f12 occupies [22013,25073), 3,060 bytes. The complete 505 raw instruction records come from the independently decoded prefix `9539d9af` and suffix `41bd52e6`, whose original exit-zero records and complete streams are fixed inputs.

| Quantity | Observed value |
| --- | ---: |
| Complete f12 raw records | 505 |
| Selected records, including the untransferred LOCK | 478 |
| Symbolically transferred instructions | 477 |
| Transferred instruction bytes | 2,909 |
| Selected HIA blocks | 9 |
| Selected CFG edges | 492 |
| Full decoded CFG edges | 520 |
| Local source/machine path matches | 21 |
| Saved flags-read relations | 68 |
| Entry block states visited | 14 |
| Entry-to-terminal paths retained | 10 |
| Synthetic semantic refusals | 3 |
| Complete input postreads, including observer | 22 |

The chosen ranges are [22013,24887) and [24993,25033). LOCK at 24882 is a five-byte preinstruction cut. Its normal decoded successor is preserved as data but is not transferred. The 27 post-atomic records, 146 bytes, are explicitly excluded. The only proved pre-atomic returned value is 65. Returns 0 and 66 and MFENCE belong to a future continuation proof.

The 10 retained entry paths comprise five invalid returns, three conservative source-trap paths and two atomic-boundary paths. Five literal-false paths are separately recorded. The proof does not claim every remaining symbolic path is concretely reachable, or that all checked-shift traps were globally eliminated.

## Relation being checked

Every selected source operation is parsed from the fixed complete function. Each local machine path tracks typed symbolic register and complete-qword frame expressions, flags, branch conditions and two-phase scratch copies. Every assignment and outgoing phi argument must match its source expression. Finite entry substitution is performed only after the local equalities hold.

The one f38 call at 23659 is connected to the fixed prior helper relation `3936f807` and exact caller ABI relation `e37934c7`, with their original successful terminals and all source/observer/stdout/stderr identities. Its result remains an opaque normalized **full u64** expression for the same arguments and callee. Volatile modeled registers and flags are forgotten after normal return; the actual result-slot reload is checked. A private f39 u32 range is not substituted for f38's result.

At the LOCK cut, actual **RDX, RAX and RCX** respectively equal the source address, expected word and desired word. The saved source expressions use the original lower bitmap and generation, the complete selector result, and the actual empty/claim branch. The XOR removal is checked rather than replaced by an OR argument.

The alignment test is the exact TEST DL,7 plus short JE. The low-eight-bit mask identity is reduced to the full address mask only because the mask is strictly below 2^8. Compensate's alignment invariant is then derived on both entry routes from the positive source start.valid conjunction and actual typed phi substitutions. The extra machine UD2 at 24866 remains in the inventory and is excluded by that derived invariant. The six source checked shifts keep their own matching trap predicates.

Synthetic normalized-record changes to XOR, the address load and the expected-word load were all refused by the same relation checker. These controls do not alter or enter a binary.

## Conditions and limits

This is a conditional relation for one immutable source/object pair and the exact decoded ISA fragment. It assumes x86-64 long mode, the specified internal argument/result ABI, a uniform code bias without wrap, CET shadow stack disabled, accessible canonical code/stack/control/argument/result addresses and normal completion of modeled private-memory accesses. Caller and helper stack probes are real reads and are covered by those access assumptions.

Complete transitive activation is [-4432,16) relative to f12 RBP, including the caller's read-only incoming return cell [8,16). External arguments and output must not physically alias this activation or code. Qword offsets within a modeled region are divisible by eight; distinct cells are therefore equal or disjoint. Complete child/control geometry is separate from a may-write set.

The current strong noninterference premise excludes interrupts, asynchronous entry, reentrancy and concurrent mutation. It is not an SMP result. The numerical target guard supplies no target mapping, permission, lifetime, MMIO classification or physical alias authority. No read or write of the prospective atomic target is performed or assumed by this theorem. The separate normal-primitive contract is a future explicit assumption, not a hardware observation.

`post-atomic-handoff-plan.json` lists the future connection obligations: RDX=a/RAX=e/RCX=d, the saved expected word at frame -1552, private frame/control preservation, original output pointer, saved BP and return address. Any complete continuation must additionally connect the normal atomic event to the exact tail and normal MFENCE/epilogue, without weakening the present conditions.

## Original records and custody

The full result is 3,831,708 bytes, SHA256 `42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe`, content Git digest `5aa552d0407f5ffc3aa12d108b6d393dceac3c9f`. Its complete bytes are in the custody archive at `data-01/f12-pre-atomic-proof-result.json`; no standalone full-result Git blob is claimed.

A fresh data-only custody method completed as `eb82e0`, exit 0, empty stderr. It preserved **38 complete files / 10,596,687 member bytes**, reread every original file, read every archive member without extracting or executing it, and decoded every saved base64 part back to the exact gzip. The gzip is 538,011 bytes, SHA256 `95730840622a9e67f986c9f4d94818bd62a5507c60e878ba3f2374a74cd2deae`, represented by 11 complete parts. Archive members use mode 0600; their original modes remain in the manifest. All 11 Git part blobs were read back and compared completely.

Original execution, complete streams, preparation, current sources, all 21 fixed inputs, the observer, result and source history are retained. The earlier complete source ae759 was syntax-checked but never used for a proof invocation. Before this first observation, ROOT found one inherited ABI identity literal altered by a text rename; the one-literal correction to 96e5 and its full forward/inverse relation are preserved. The initial attempt to write under the full /workspace filesystem is also preserved as a materialization failure. None of these historical records is relabeled as a successful proof.

Independent source peer b452b70f and observer peer 746bfeed are included verbatim. They preceded the sole observation and do not claim that a later physical atomic or fence operation was tested.
