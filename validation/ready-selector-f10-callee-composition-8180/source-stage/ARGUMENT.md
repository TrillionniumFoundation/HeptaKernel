# f10 conditional callee composition

## Purpose and evidence boundary

This argument specifies the next composition of the complete f10 caller with the complete f11 and f12 conditional normal-return relations. It is source work. Its publication does not report a successful composition observation or close a whole-system gate.

The fixed caller result is `8b67b188c344d4a6572eb441cfb07a5f1f3decd4` (2,190,873 bytes), produced by the original 86ac7e/session59397 observation ending at 13ec41 exit 0. It covers all 400 caller instructions, 2,539 bytes, 409 CFG edges and nine HIA blocks. Its complete custody is in [the actual READY](../../ready-selector-f10-full-caller-refinement-source-8180/actual-01/READY.json). The prior caller theorem deliberately leaves the f11/f12 normal-call behavior as a compositional premise.

The f12 complete relation is `fa0d83228c193bc43ef337f42e63f390ec4c32aa`, original 6cce20 exit 0. Its independent saved-data result is `1d2c2c9b6787b0c8444aa42e4c7fcb72cb9aca51`, original cd5613 exit 0. The complete f11 composition is being corrected after the retained c3effe failure. Its new source is `f07b6e7f282da47076a82dc227683e06983bc939`; neither that source nor its first-observation gate supplies a successful actual result. A frozen composition recipe must bind a complete successful f11 result and its original record before this argument is mechanically instantiated.

All functions refer to the fixed HIA module `d4de068775008199b30699cd89f756220d5b8f6a` and fixed object `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`. The object identity is a content identity; its availability must come from an actually retained whole payload, not an assumption that the computed identity is a separately stored Git blob. No compiler, original producer, target, loader or guest is invoked by the proposed saved-data composition.

## Caller paths and ordered call substitution

Write the six u64 entry values as `(a,w,n,c,s,r)` for slot, before, count, current, selected and reason. Let

```text
V = (1 < n <= 32) and (c < n) and (s < n) and (c != s)
i = sub64(n,1)
h = full_u64_result_of_f38(and64(w,0xffffffff), i, c)
G = (h == s) and (s < i)
```

The fixed source has seven syntactic normal-return paths. The conditions below are explanatory renderings; the saved expression trees remain the authoritative byte-bound representation and are substituted without a solver or numerical sampling.

| Route | Condition after entry | Calls before normal return | Caller result |
| --- | --- | --- | --- |
| Invalid entry | !V | None | 65 |
| Invalid running reason | V, c != i, r != 0, r != 1 | None | 65 |
| Running block | V, c != i, r != 0, r == 1 | f12(a,w,n,c,s) | Complete f12 result |
| Invalid preemption | V, c != i, r == 0, !G | f38(w & 0xffffffff,i,c) | 65 |
| Compensating preemption | V, c != i, r == 0, G | f38(w & 0xffffffff,i,c), then f11(a,w,i,c,s) | Complete f11 result |
| Invalid idle reason | V, c == i, r != 2 | None | 65 |
| Idle wake | V, c == i, r == 2 | f12(a,w,n,c,s) | Complete f12 result |

The three machine call sites are f38 at 27047, f11 at 27404 and f12 at 27530. There are four saved local call-trace records because the preempt block has two alternative local paths. These are not four distinct call sites.

The initial caller theorem represents each result by a full-u64 `normal_call_result` scoped to the same paired source/machine invocation and site. Composition adds the corresponding complete callee relation to that witness. It never changes the original report or replaces an unconstrained result by a small integer on the strength of a name or an expected return code. f11 receives `n-1`; f12 receives `n`. The exact order of all five payload arguments is checked.

The f38 result remains full u64. The fixed complete f38/f39 theorem `3936f807a7b4217057fb47cd8006eef3a29215f6` supplies its relation under its original premises. A nested f38 term in f12 is instantiated with f12's arguments. It is not identified with the outer f10 helper merely because both call f38. In particular, the count can differ. Distinct effectful f11/f12 invocation events are never identified or treated as a deterministic pure function.

## Normal callee cases and event variables

For f11 the complete normal relation consists of two pre-event invalid routes returning 65 and one pre-event atomic route with two complementary event partitions. For f12 it consists of five pre-event invalid routes returning 65 and two pre-event atomic routes, each with those two partitions. Every route retains its complete original precondition expression, source route and frame/restoration conclusion.

For each reached atomic call event, introduce an independently scoped u64 `q`, its value read at the single written normal CMPXCHG event. Let the bound source operands at that event be `(A,E,D)`. Under the fixed written normal-ISA primitive:

- If q == E, the event writes D, the normal tail executes its retained MFENCE, and the complete normal result qword is 0.
- If q != E, the event writes q back under the same read/write-authority requirement and the complete normal result qword is 66.

The event returns q in RAX in either class. Both classes forget all six arithmetic flags before the fresh tail CMP/TEST writers. The later return classification uses the private expected qword and newly produced ZF. It does not reuse CMPXCHG's flags.

q is not the caller's before argument, an earlier shared-memory observation, or the shared-memory value at return. The relation does not establish that the shared location still contains D or q when the caller returns. The successful result is conditional on the event, fence, output store and epilogue all completing normally. There is no normal-return or rollback conclusion for a faulting continuation.

An unreduced substitution emits 26 syntactic conjunction cases: four caller-invalid cases, four f11 cases for the single f11 route, and eighteen f12 cases for the two f12 routes. This is an exhaustive structural expansion of the saved normal relations, not a claim that all 26 conjunctions are satisfiable. Impossible conjunctions may remain in the output. The checker must not invent a feasibility proof, remove a route based on sampling, or count this expansion as executed tests.

## Frame composition and enclosing-caller preservation

Let P be the live f10 RBP. The caller stack pointer before each CALL is P-1808. CALL writes its return qword at [P-1816,P-1808); the callee saves P at [P-1824,P-1816), so its frame base is Q=P-1824. The argument vector begins at P-1808=Q+16, with eight-byte payloads at a 16-byte stride. The result is [P-1296,P-1288)=[Q+528,Q+536).

| Callee | Complete activation in callee coordinates | Translation into f10 coordinates |
| --- | --- | --- |
| f38 including nested f39 | [-2192,16) | [-4016,-1808) |
| f11 | [-1712,16) | [-3536,-1808) |
| f12 including nested f38/f39 | [-4432,16) | [-6256,-1808) |
| Live f10 parent | Not translated | [-1808,16) |

These complete spans include the read-only incoming return qwords. A proof about only writable locals would miss control cells. Child and parent endpoints coincide at -1808 without overlapping. Actual physical isolation, canonical mapped addresses, permissions, lifetime, immutable code and absence of wrap remain separate environment premises. Distinct virtual offsets are insufficient.

The behavioral preservation argument has three steps.

1. **Exhaust ordinary writes.** For f11, enumerate writes from every saved prelude, block path and tail and compare the write-site union with the complete raw inventory. Account for the shared LOCK separately. Ordinary destinations must be the private frame including saved BP and the designated result qword. No ordinary write targets the incoming return. For f12, combine its complete pre-boundary may-write relation with every tail write, including the nested helper footprint. For f38, use the complete transitive helper footprint.
2. **Translate every allowed write region.** Child-private writes remain below P-1808. The only ordinary write inside f10 is the result [P-1296,P-1288). Nested helper result cells remain inside their owning callee. Child CALL and saved-BP words lie below the parent. The atomic event accesses only its identified shared target [A,A+8).
3. **Apply physical isolation and normal control restoration.** The shared target and every child-private region must avoid the entire parent [-1808,16), enclosing caller payloads, external output and code, except the designated result is permitted in the parent. A normal callee restores P and P-1808 and consumes the exact CALL continuation. All other parent bytes, output pointer [-8,0), saved BP [0,8), incoming return [8,16), enclosing arguments and external output therefore remain unchanged until f10's own normal output store.

For f12, the fixed pre-boundary footprint includes locals [-2224,0), saved BP [0,8), nested helper activation [-4432,-2224), and the external result on invalid return. Its helper result [-1712,-1704) lies within f12's private locals. The complete tail adds only the designated output and private writes; its shared event is separate. For f38, nested return, saved-BP, locals and result writes are included in the transitive footprint. Frame size alone does not prove parent preservation.

The new checker must bind this inventory and every control-cell record to actual complete callee reports. It must compare the raw destination set, trace write-site set, region widths and all tail stores; source-stage assertions or aggregate true flags are insufficient.

## Avoiding circular discharge

The original caller report remains immutable, including all thirteen precondition sentences. Its ninth sentence supplies the unproved f11/f12 normal-callee behavior: matching result, continuation, RBP/RSP restoration and complete parent/enclosing-region preservation.

Represent the original implication as:

```text
P_caller and C_f11 and C_f12 => R_f10
```

P_caller retains environmental, source/byte identity, paired-event, helper and normal-execution conditions. C_f11 and C_f12 are the behavioral obligations from the ninth sentence. Establish each required C_j using the complete callee relation:

```text
Q_environment and R_j and complete_write_coverage_j => C_j
```

Then bind the same normal result witness in the original f10 relation. The new derivation must not assume the behavioral sentence being discharged. Its premise map must identify environmental clauses retained and behavioral clauses derived. It must keep physical separation, normal access, no asynchronous interference and written-ISA assumptions explicit.

This supplies no unconditional call totality, exception-handler behavior, actual stack ownership, page mapping, SMP authority, hardware atomicity or fence qualification. Numeric slot alignment proves none of those. The written normal primitive remains fixed by `522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65`.
## Data-only mechanical realization

The new checker connects the saved complete relations. It parses fixed HIA declarations for argument names; compares three sites and ordered vectors; substitutes entry symbols recursively through complete callee condition/operand trees; emits the 26-case conjunction; and binds each chosen result to the original caller invocation witness. It checks all inherited normal-return, control and frame statements and the full write-set composition.

This is structural substitution, without executing HIA/x86, interpreting instructions, solving SMT constraints or replaying an earlier producer. Reject foreign entry variables. Scope shared event variables to their activation and site. Keep helper terms full u64 with exact arguments. Retain complete conditions, routes and eight-byte output values. No low-bit truncation or weakened type is permitted.

Freeze the whole caller/callee results, complete original execution records and streams, fixed sources/recipes and independent actual reader records. Verify whole identities and precise original stat integers as saved data. Preserve the original f11 c3effe failure separately. Freeze new source, recipe, inputs and fresh outputs before one separately reviewed first observation.

Required rejection controls are metadata variations of this new join: wrong f11 count, permuted arguments, omitted incoming return, missing nested helper writes, conflated invocation witnesses and omitted premises. These controls use the new join only; earlier methods and targets are not rerun.

Acceptance requires the unique successful original terminal, complete stdout/stderr and report, no failure marker, all unchanged input/source afterreads and an independent actual-output review. Retain any failed or unknown observation. A correction needs separately identified source, recipe and outputs.

## Remaining whole-system work

This addresses one fixed caller/callee proof gap in the ready-selector chain. All 17 whole-system gates remain open. This source-stage argument completes no syscall and makes no hardware-execution or full Linux rewrite claim.
