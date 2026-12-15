# Transition caller stack lower bound

This is a source and integer-arithmetic review, with zero compiler, gate, subject or guest execution. The original failed transition graph remains failed. The original whole request object remains unchanged in this evidence.

## Actual result supplied by the root reviewer

Root reported that the complete fe3f64cc127fb49acb3c44c65b00292d8ec4cca4 local static build compiled all eight objects and analyzed all fifteen exports. Thirteen retained exports passed. New transition prepare and validate required 75,232 and 78,016 policy bytes. In the same graph, the retained request prepare has complete export bound C = 20,008. This review did not independently open the raw local build report; those numbers are explicitly parent-reported actual results.

## Why caller-only flattening cannot finish this gate

The fixed policy is 3 × (C + 8) + 4,096 ≤ 65,536, so C ≤ 20,472. A new caller has only 464 bytes above the original request prepare. The fixed Core f33d8da316de8fdf27b504371f1a5310997ff548 generator uses `(maximum_defined_value_id + 2) * 16 + 576` for every internal function. The stored maximum starts at zero and only increases. Consequently even a hypothetical internal function with no additional value identifiers reserves at least 608 bytes. `function_start` reserves that complete frame before the body. The original scalar, views, subviews and disjoint overlays preserve this calculation.

The external borrowed-view import is a real E8 CALL. The only tail optimization in the retained core call implementation is for a call to the same internal function. It cannot turn the imported original request export into a tail transfer. Thus, even ignoring the transition export wrapper, saved RBP, return slots and all other helper frames, the complete caller bound is at least 20,008 + 608 = 20,616. Its policy size is at least 3 × (20,616 + 8) + 4,096 = 65,968, already 432 bytes over the fixed capacity. The actual three-argument export wrapper also reserves 112 bytes; omitting that positive cost only makes this lower bound more conservative.

The six complete original source/lock files are archived unchanged under `originals/`. `report.json` includes complete relevant function definitions, precise source repository/commit/path identities, and the integer arithmetic. These are data copies for review, not a compiler or build replacement.

## Work following this finding

Root accepted this bound and assigned equivalent source reductions in three separately owned modules: the request provider, the state checks, and this transition caller. This report does not authorize a stack-policy change or dropping any provider, guard, output, or import. The transition author will flatten sequencing and validation while retaining original request calls, the original provider order, complete step metadata, late failure observations and publication conditions. Root will synchronize exact identities and re-run the full graph after complete review. No new bound is predicted to pass; all eight ordinary host pins remain PENDING. No physical zero, allocation authority, publication, commit, resident fit or runtime qualification is granted.
