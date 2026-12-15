# Independent review of the final phased transition source

This review found no definite source blocker in `e9d159877b1ba1dd77ea1f5cbb40aa27fcadb287`. It covers the complete source and its complete original baseline. `/root/ci_validation_review` did not author the transition refactor; the reviewer did author the separately identified request-provider refactor. No compiled or execution qualification is claimed.

## Exact identities

| Item | Identity |
|---|---|
| Candidate source | `src/default_task_domain_vm_transition.hepta` |
| Candidate commit | `e9d159877b1ba1dd77ea1f5cbb40aa27fcadb287` |
| Candidate tree | `6ff43e7650de02269fa2749ce489d5972b2f749e` |
| Candidate bytes | 77,776 |
| Candidate SHA-256 | `c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87` |
| Candidate Git blob | `221e8d4365521f66fc56ba2675d550a42ee8eb5b` |
| Original commit | `f96f67010828c8d5c333d931869723dfae08f843` |
| Original source bytes / SHA-256 | 72,681 / `ab913b9f3f524518de3795026aadd4fabcb5fc9cc7c5672c9d0937b257ad48a2` |
| Original Git blob | `4516f363b062652381aa84a145a64520d79624ad` |

Intermediate `416cb5da35aae2927ed15c383ccddf0b8bf26d97` was reviewed separately and then compared in full against this final source. Its review does not stand in for the final version. Compared with the original, the final source preserves 47 complete function bodies, changes the two public bodies, replaces six private orchestration functions with 17 helpers, and contains 66 functions total. Compared with 416cb, 61 bodies are identical, two public bodies change, three helpers are added, and two are removed.

The header and all public/import signatures remain byte-identical. The complete function partition reassembles every source byte. Source-text checks found no mismatch in explicit named-call argument/result types, effect subsets, branch/jump/return types or call-graph reachability. All 66 functions are reachable, with no call cycle. These lexical checks are not a HIA compiler or interpreter.

## Request transport and phase ordering

The final version removes `vt_begin_at`. Both public entries now clear the exact destination work half, end that clear loan, then invoke the complete request provider through its original full-size borrowed view. The extracted original 217-byte request sequence matches both final sequences under exact identifier changes. The prepare sequence is 220 bytes. The validate sequence is 227 bytes and changes only the relative 256 offset to the absolute 524,544 offset, exactly 524,288 + 256. The 127,872-byte length, full-u64 result and loan ending are unchanged.

This creates two actual request relocation sites, one per public entry. Together with the other five unchanged import sites, the transition caller has seven sites. This is a source inventory, not an execution count. With the separately revised request dependency, the planned whole graph must require the actual fourteen relocations; the root must validate the exact integrated graph.

The original order remains map, owner reconciliation, final PMM count, shadow, state-stage check, resource-count invariants, finish fields, observation, then magic. The final helpers group finish and publication without placing them before any original phase. The exact original stage body is reconstructed after removing only its added outer guard/loan and renaming locals; both original child loan endings, full-u64 diagnostic store and failure classification remain intact.

## Failure and private-byte equivalence

| Boundary | Exact final behavior |
|---|---|
| Prepare shape rejection | Direct original -22 branch, before clear or payload work. |
| Validator shape/header/freshness rejection | Complete original preflight result is returned before upper-half clear; whole bundle remains unchanged. |
| Request provider rejection | Clear and provider private effects remain. All later phase guards forward the original full-u64 result before borrowing or calling. Final publication receives the original request result and skips observation and magic. |
| RETURN_ONLY | The unchanged prefix sets disposition 1. Every remaining operation phase skips; original context, seed and any prior capacity count effects remain. Successful return-only still observes and writes magic last. |
| Conversion or later phase rejection | The first error short-circuits all subsequent operation phases. Because the original request succeeded, final publication still observes once before returning the exact error. No rollback or magic is introduced. |
| Successful full operation | The complete original phase sequence runs; observation precedes the final magic write. |
| Validation comparison failure | Only after successful recomputation does the original complete comparison run; mismatch returns -5 and may retain a complete private READY upper half, as before. |

The original request result and final phase result remain distinct through both finalizers. That preserves the subtle boundary between a request rejection, which must not observe, and a later rejection, which must observe already-retained private effects.

Repeated disposition reads preserve the original decision under the existing exclusive-root contract. Clear initializes header word 16 to zero, and seed does not write it. Only return-only writes 1 before operation phases. Map, reconciliation, count, shadow and stage leave that word unchanged. Finish fields writes 2 or 3 after the last phase guard. No claim of new concurrency authority is made.

The complete PMM call wrapper, 64-step logic, 4,096-byte metadata before/after checks, attempted-versus-accepted accounting, owner checks, shadow provider, resource counts and whole snapshots remain among the 47 unchanged functions. Late private writes are preserved rather than rolled back or hidden.

## Validator bounds and loans

Prepare work is [0,524288). Validate work is [524288,1048576), inside the original 1,048,576-byte bundle. The inlined validator request view is [524544,652416). Every other mutable phase view stays within the upper half. No new helper mutably borrows the lower half. The original `vt_bundle_equal` still compares every byte of both 524,288-byte halves through read-only views.

Stage still receives the 64-byte config at relative offset 384 and the complete 122,880-byte staged context at relative offset 128,128. Both child loans end before the original eight-byte diagnostic write at relative offset 137,256. Every added parent work loan ends before the next phase. The phase-predicate read loan ends before a mutable phase begins.

Magic remains the final write. The validator's later whole comparison is read-only. A successful private proposal does not establish physical zero completion, publication, resource reclamation, a live VM commit or syscall completion.

## Evidence limits

The JSON includes exact complete-function identities, the full import/call inventory, original and intermediate partitions, mechanical request/stage core comparisons, lexical checks, source ranges and every refusal boundary. Fragment Git hashes use the ordinary Git blob formula; they do not imply that each function is independently stored as a repository file.

This evidence adds no production changes and moves no ref. There were zero Python/AST runs, model predictions, HIA parser/interpreter runs, compiler executions, native calls or guest executions. JavaScript source-text comparison and hashing were used. The transition ABI and builder must still be synchronized to this final source and the exact request/state revisions. No actual new C bound or stack PASS is inferred. Historical native/model results retain their original source attribution; the root's complete all-object, all-gate, all-export build remains required.
