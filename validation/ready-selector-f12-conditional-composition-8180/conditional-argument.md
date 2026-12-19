# Fixed f12 conditional composition: source-only proposal

This packet prepares a new saved-data join for the complete f12 function in the fixed stack module. The new join has **not run**. Its source and twenty inputs have passed a standard-library AST/whole-byte preparation read; that read did not call the join, an earlier proof, a decoder, a compiler, or a target. A successful future join would establish compatibility and coverage of the saved evidence under the conditions below. It would not constitute a new hardware experiment or an unconditional kernel theorem.

## Exact evidence

| Role | Complete immutable identity |
| --- | --- |
| HIA module | d4de068775008199b30699cd89f756220d5b8f6a, 85,613 bytes |
| HIA f12 function | d2ca96708288209b36773c066e6fdb644f098555, 3,613 bytes |
| Whole object, treated as data | ee8035b0ebab314f02a2bfa7f262f80721dd24bd, 73,120 bytes |
| Original prefix decode | 9539d9afa5e2c395fa8d4f2f7863892bdcb3f520 |
| Original suffix decode | 41bd52e64be6e57bed3a7c5638d7fb197ed90bf8 |
| Original pre-LOCK relation | 5aa552d0407f5ffc3aa12d108b6d393dceac3c9f |
| Original pre-LOCK execution | 66c73843a036e3987ce728c925ca4729816c0b82; 21b5c0 / session 34689 to 5e3dbb, exit 0 |
| Saved expected-cell/control join | d184176c8cf1925673b484e03de719756b36c0b6 |
| Original boundary join execution | d36f849e40902f1b692fe60f904a128d6fc4f352; 5c9ffa, exit 0 |
| Saved six-shift argument join | a460cc1680c01c3caf8c2a716f1733cd60d3762d |
| Six-shift original execution history | 6371ba0e2570d7aaedd4a9faa52cd1dc214b9ac5; second version e6a1c1, exit 0; first failure 56168d retained |
| Original conditional post-CAS tail | b1026932c2a4bd447191c7f9217ba13bfc9b5d36 |
| Original tail execution | 224380175c38253f55e1028e82613c6e6c270f2b; f73273, exit 0 |
| Written normal primitive contract | 522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65, status CONDITIONAL_NORMAL_PRIMITIVE_CONTRACT_DRAFT |

The recipe lists all twenty exact sizes, SHA-256 hashes, Git blob identities, and owned local paths. The original pre-LOCK report's content hash is preserved in its previously published custody archive; this packet does not imply that every referenced content hash was separately uploaded as a raw Git blob. The new source never imports or invokes any input source.

## What is being combined

The complete f12 byte interval is [22013,25073), 3,060 bytes and 505 decoded instructions. The saved relations partition it as follows:

| Ownership in the composition | Instructions | Bytes |
| --- | ---: | ---: |
| Original pre-LOCK and invalid-return transfers | 477 | 2,909 |
| LOCK at 24882, decoded but not transferred by either proof | 1 | 5 |
| Original post-CAS tail transfers | 27 | 146 |
| Complete fixed function | 505 | 3,060 |

The preproof's complete saved graph contains 492 edges, including 24882 to the token pre_LOCK_boundary. The tail graph contains 28 edges. The proposed join reconstructs the complete raw graph from the saved decoded control fields and compares each edge with the original two decoder graphs. It then replaces exactly the pre-LOCK boundary token with 24882 to 24887 **under the normal primitive assumption**, and requires the union to equal all 520 raw edges.

This comparison retains the external helper edge 23659 to 70373 and its distinct normal-return continuation to 23664. It also retains all seven UD2 edges and all three RET edges. No arbitrary fallthrough is inserted across a trap, return, or absent byte range. Every saved local preproof trace is linked to the graph; the two tail traces cover every tail row and edge.

The selector helper remains the same prior conditional full-u64 relation. No new intrinsic range for its result is assumed. The admitted matching-claim route equates pick to selected where the prior source guards supply the required bound.

## The pre-LOCK facts actually available

The original preproof supplies five normal invalid-return routes and two admitted routes reaching the atomic boundary, together with three conservative variable-count trap routes. The fixed six-shift result joins those three paths to the saved count inequalities and retains the five constant-false instances. The source alignment rejection is a separate derivation from the original entry guard. The new composition checks the exact source paths, phi substitutions, raw guard windows, and saved CF writers; it does not rerun the arithmetic proof or any decoder.

For each admitted empty/claim route, the saved boundary result connects:

- RDX to the source address a.
- RAX to the source expected value e.
- RCX to the source desired value d.
- The complete private qword at P-1552 to that same e, last stored at 24823 and reloaded into RAX at 24868.
- RBP to P and RSP to P-2224.
- P-8 to the saved external result pointer.
- P to the saved caller BP, and P+8 to the original incoming return PC.

The preproof does not export a separate register/control snapshot for the latter five items. Their basis is its exact liveBlockInvariant assertion and the already successful saved proof. The new source binds the complete original checker, the exact assertion, the original terminal and streams, and the separate boundary result. It does not manufacture a missing snapshot or claim to execute that assertion again.

The transitive activation is [P-4432,P+16). This includes the caller, nested selector/provider activation, saved BP values, and incoming return controls. Geometry alone supplies neither permissions nor physical separation.

## The normal primitive assumption

For the exact F0 48 0F B1 0A encoding, the fixed written contract assumes a normal LOCK CMPXCHG64 event on the admitted physical eight-byte cell S. Its prestate is RDX=a, RAX=e, RCX=d.

Let q be the u64 value read at that event. On equality the event writes d and leaves RAX=e=q. On inequality the event writes back q and loads q into RAX. Thus both normal outcomes supply RAX=q at 24887. The stated normal instruction preserves the other GPRs, including RBP and RSP.

Preserving the private expected/control cells additionally requires the contract's **physical** separation of S from code, the entire [P-4432,P+16) activation, external inputs/results and other private proof-owned cells. Different virtual addresses are insufficient. Valid stable translations, read/write authority on both outcomes, admitted coherent WB memory, compatible access discipline and actual normal completion remain premises.

The original preproof's eleven sentences are retained verbatim, including its strong restrictions on interrupt, signal, concurrent mutation, asynchronous entry, reentrancy, private ownership and normal accesses. The primitive contract contains more general concurrency language; the composition does not use that language to weaken the original theorem. Extending validity and ownership through the continuation is an additional explicit obligation.

No CAS flags are used in the tail bridge. All six arithmetic flags may be forgotten after the event.

## Transport through the saved tail

The original tail relation ranges over every u64 q and e, using the complementary classes q=e and q!=e. It is not a set of representative numeric tests.

The tail stores the complete RAX value in seen at P-1584, reloads the preserved expected qword from P-1552, and compares them. CMP at 24908 defines the ZF consumed by SETE at 24911. MOVZX normalizes the result, and TEST at 24931 defines a fresh ZF for JE at 24934. The join checks both writer/value relations and does not adopt CMPXCHG flags.

On q=e, the normal source success path retains MFENCE at 24950, writes the full result qword 0, reads the saved controls normally, and returns through RET at 24992. On q!=e, the stale path writes 66 without that source fence and returns through RET at 25072. Both restore the saved caller BP and original return PC, with post-RET RSP=P+16, under the unchanged platform and control-memory assumptions.

The preproof's normal invalid path is separate: result 65 through RET at 25032, with no atomic event or source fence on that route. The new join keeps each of the five original entry conditions.

## Conditional conclusion and limits

For a typed entry invocation, subject to the retained preproof/helper conditions, the fixed saved count/alignment arguments, and the additional normal primitive/continuation assumptions:

1. An original invalid route has its original normal result 65.
2. An admitted empty or matching-claim route has the exact source a/e/d boundary and preserved e/control interface.
3. A normal primitive supplies the event value q without destroying the required private interface.
4. The universal saved tail then gives normal result 0 on q=e or 66 on q!=e, including the respective normal fence and epilogue obligations.

This is a composition of existing conditional relations and a written ISA assumption. A successful new data join would support that evidence connection. It would not prove actual memory mappings, atomic hardware behavior, complete scheduler/CAS protocols, ABA prevention, IRQ/SMP correctness, or Linux completeness.

If the event occurs and a later fence, store, LEAVE or RET faults, no normal return or automatic rollback follows. q is an event value; neither q nor the event's written value is asserted to remain in S at return. The unused stack padding retains no invented initialized value or control role.

## New checker and custody

The program parses JSON integers exactly with Python integers. Floating point metadata is parsed as Decimal and cannot silently enter selected semantic output. Duplicate keys and nonfinite numbers are rejected. All twenty inputs and the new source receive full postreads. It writes only to a fresh owned output directory and creates 0600 files exclusively.

Eight planned negative controls mutate only in-memory copies of saved metadata: a missing tail edge, premature preproof crossing of LOCK, a wrong expected cell, a relabeled incoming return cell, a removed strong premise, a removed success fence, a wrong guard CF writer, and consumption of primitive flags. These are refusal checks, not target tests. They have not run yet.

The frozen recipe requires ROOT and independent review before the first new data invocation. It clears the environment, preserves complete exclusive stdout/stderr files, and applies a 60-second external kill bound plus finite memory/CPU/file limits. Success requires the original process terminal, empty complete stderr, whole output and input/source postreads, and no failure marker. A success-shaped report alone is insufficient; any failure marker overrides it. No previous method is to be replayed.
