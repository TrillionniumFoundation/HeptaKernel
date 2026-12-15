# Independent source review: transition phase and PMM-step split

The HIA-only candidate `047bd18cbb83b63b5d2c706a46269abbc2dfca14` has no definite source blocker in this review. This is an independent review by `ci_validation_review` of code authored by `kernel_gap_review`. It is source analysis, not compiler, stack, model or native qualification.

## Exact inputs

| Revision | Source bytes | SHA-256 |
|---|---:|---|
| Parent `a74b2159ebc0827d0a80d7e7b4758e3e4b3f9b13` | 77,776 | `c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87` |
| Candidate `047bd18cbb83b63b5d2c706a46269abbc2dfca14` | 79,802 | `0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64` |

Both inputs are the complete `src/default_task_domain_vm_transition.hepta`. The Git comparison has one changed path. The import/export preamble and seven external call records are identical. The decomposition confirms 62 complete original function bodies unchanged, four changed functions and five added helpers: 71 functions, 227 blocks, 312 direct calls, 82 borrow sites and 82 loan ends.

## Conversion, count and operation

The new public phases occur in the original order: request, conversion, initial count, operation, map, reconciliation, final count, shadow, stage and finalization. Both public functions reconstruct exactly to the parent after removing the two new phase calls and restoring the map input variable.

The prefix through `vt_stage_owner` is a byte-identical 1,175-byte fragment. The original successful result-read segment (337 bytes), bad block and refusal tail are also exact. The removed query/operation branches are separately checked against the new wrappers. An initial nonempty proposal has phase zero because the whole proposal region was cleared and the intervening request, context-copy, seed and owner-stage writes do not touch header offset 16. Thus the added guards cannot skip the first count or a subsequent operation after a successful count. RETURN_ONLY sets phase one and skips both. Nonzero count maps to the same full-u64 -5, while an operation error retains its exact u64 value. Mmap capacity shortage retains one completed count and no PMM step.

## PMM step

The original `vt_step` reconstructs to all 3,013 original bytes by joining its unchanged guard, the new helper's 966-byte preparation fragment, its original single PMM invocation, and the new finish helper's 1,669-byte tail.

Preparation copies the entire 4,096-byte before metadata, ends both loans in the original order, writes all four request words and increments attempted. The original PMM invocation still records raw u32. Finish first stores the entire 4,096-byte after metadata, then checks the u32 and full reply status, then the unchanged complete transition predicate. Accepted increments only after all checks. Allocation creates only pending zero obligations; release uses the original inverse predicate and counter. Every failure preserves the same private effects.

Both public base offsets, the first-half validator protection, complete snapshot comparison, late observer and final magic write remain unchanged. No provider implementation, loop bound, error code, compiler limit or stack budget is changed by this HIA-only patch.

## Remaining gate

The refactor returns the large conversion/prefix and preparation frames before deeper calls. That is a source-level reason to expect a different stack peak, not a measured reduction. All fifteen new fixed stack analyses and the complete native build remain pending. The previous efcb static failure and every historical model/native receipt retain their original identities. All eight future host object pins remain PENDING. ABI, builder and workflow synchronization is outside this HIA-only checkpoint and must be reviewed separately.

## Evidence

`report.json` records each refusal/success path, source signatures, external sites, root/loan boundaries and qualification limits. `source-transformation.json` records the full function identities, unchanged list, exact changed and added source bodies, and byte reconstruction evidence.

This review used read-only Git API retrieval, UTF-8/SHA-256/Git-blob checks, JavaScript source comparisons and manual control-flow analysis. It performed zero Python, HIA author, compiler, model campaign, native subject or guest execution and moved no reference.
