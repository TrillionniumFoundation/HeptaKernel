# Supplied interval accounting: publication status

This source publication builds on the owned-group revision2 in commit `2b5eacb2f06abbc1eb08484b3f4895c8e7d915c9`. The adapter charges the old member and old USER/SYSTEM class, stages the complete owner privately, and publishes only after a complete-u64 provider success. It checks supplied clock tags and ordering; trusted clock acquisition and task identity issuance remain separate work.

## Observed results

| Layer | Result |
|---|---|
| Source recovery | All five frozen files matched their original byte counts, SHA-256 and Git blob IDs and received full GitHub readback. |
| Independent source review | PASS: 18 functions, 63 blocks, 588 operations, 55 edges, 28 literal borrows and matching ends. |
| First model campaign | Actual terminal `7a843c`, exit 1: 136 returned cases, 135 verified. A nonzero-counter synthetic seed incorrectly had zero sequence. |
| Corrected model campaign | Actual terminal `195f09`, exit 0: 191 returned and verified cases, 55 successes, 136 refusals, 9 histories. |
| Complete raw model reports | Not recovered after the temporary filesystem reset. Terminal SDK evidence is preserved here, but per-record audit and full raw-report archival remain open. |
| HIA compilation, graph/ABI/text/stack checks | Not executed for this adapter. The dependency's revision2 build is also pending. |
| Native, guest, CI, full Linux | Not qualified; overall HOLD. |

## Preserved history

The five files were frozen before model execution. The ABI qualification fields and documentation's pre-model statements describe that earlier snapshot; this addendum gives the observed result. The active documentation has only a new status pointer. Its exact original is retained as `frozen-pre-model-documentation.md`; HIA, author, oracle and ABI remain byte-identical to reviewed revision3.

Revision3 changed exactly two fixture initialization lines: four CPU-wrap seeds use leaf sequences 1/1, and the non-CPU preservation seed uses sequence 1/0. Positive sequences make the already nonzero counters canonical. No transition, predictor, HIA, author or provider behavior was changed. The old oracle remains as `original-revision2-oracle.py`.

The successful terminal identifies a 1,669,187-byte raw report, SHA-256 `55bcba084219406f10284f8fa5eac5a3400dbfab9511e127e98123e3a203a860`. The failed raw report was 1,188,559 bytes, SHA-256 `5a0bdcf68c0cc74697178ef4ebccadb5879b94951dbec28c1fa8214e2b347d73`. Neither full report is included. A later rerun must be recorded as a new attempt, never substituted for these originals.

`actual7a843c-retained-store-string.json` preserves the original serialized store value, itself a JSON text string. `actual7a843c-tool-original.json` decodes that one outer string layer; all scope/request/result fields and original output remain unchanged. `actual195f09-tool-original.json` was already an object. These are retained terminal responses, not new executions.

## Remaining gates

The next coordinator is source229 revision2/freeze02, HIA SHA-256 `88f7fbdcce324709b34658d22cdea29404189e05becfe6050fe70f3c86b7c305`. Fresh fixed-compiler bindings, actual compile/link/import/relocation/text checks, measured stack and an ordinary-buffer native campaign remain necessary. The 65,536-byte stack policy is unchanged. Model-only shapes, synthetic provider statuses and constructed numerical predecessors are not native qualification.

An EOI error after adapter success must not replay the already committed old interval. Real nanosecond clock acquisition, identity issuance, scheduler capture points, death/reaping/parent transfer and concurrency remain open kernel integration work.

## Producer composition boundary

This adapter emits CPU ADD events only. From its all-zero constructor, the seven non-CPU counters stay zero; the model's non-CPU preservation seed is a synthetic predecessor, not a mixed-producer history. Calling the embedded owner directly to add I/O or other events would also change leaf sequence without advancing the outer interval token, invalidating its sequence-sum invariant. A future producer integration must update both within one outer transaction.

Accounting refusal preserves this module's public owner, not an external scheduler owner that may already have changed. The existing terminal's final EOI status alone cannot distinguish every prior commit outcome. Actual capture/commit receipts and pending-drain semantics must be designed and verified before scheduler integration.
