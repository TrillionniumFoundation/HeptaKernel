# Pool-pair normal host peer review

This directory records a **source-only peer review** of candidate `28d17f5e69612248725fdb5e165781b78dc6a94f` and its two narrow corrections, ending at `a92f17156adab942bb0bceb313b962dcdfe7e596` (tree `bd124b336c2b3442bf01e57c6e0a4769bb42d6c7`).

No Python, compiler, subject, provider or guest was executed during this review. No workflow was triggered and no ref was moved. The complete normal host result remains pending. The original compile-only evidence is a separate qualification at source `50d0e1db2e7ef2bebd3759b96257f81c3a5810ee`; this review does not recreate or reattribute it.

## Reviewed files and retained source closure

The review read the complete new runner, behavior workflow and host document, the independent model/cases/model document, and the referenced native builder and compile workflow. `source-inventory.json` binds every one of the six added host inputs to its full byte count, SHA256 and remotely verified Git blob at the fixed candidate.

The host source set is the unchanged native builder source set plus the runner, host document, model document, behavior workflow, oracle and case generator. All six are explicitly captured by `host.source_paths()`, saved before operation, checked again from the current checkout, and included in the final same-HEAD Git-blob comparison. The workflow's branch-scoped paths cover all six. This review did not execute the transitive source-enumeration function.

## Two source findings and exact fixes

1. **Unentered domain request operation.** The original HIA `dp_prepare_domain` writes zero to relative offset 264. The model initially wrote one. A left-domain refusal therefore predicted an incorrect operation byte for the already-prepared but unentered right domain, at absolute work offset 33288. Commit `f18fcf9f512e3a86b4a6c897f0dc837966f37c6b` changes only that model literal, from `words(1, 1, ...)` to `words(1, 0, ...)`. Production HIA is unchanged.
2. **Exact persisted JSON representation.** Successful oracle attribution contains tuple-valued domain stages/results. JSON serializes these as arrays, decoded as lists. The original `verify_prepared` would compare those saved lists against fresh tuples and refuse. Commit `a92f17156adab942bb0bceb313b962dcdfe7e596` changes only the inventory's attribution expression to `json.loads(json.dumps(info))`. It preserves every field, order and arbitrary-precision integer while using the same official persisted representation on both sides of the existing strict comparison.

Neither finding is labeled an observed native failure. Both arose from exact source/type inspection. `api-two-fix-compare.json` is the complete GitHub compare response from the original reviewed candidate to the fixed tip; it contains only the two one-line replacements. Both final files were fetched again and compared in full with the authored fixes.

## Root, return and custody review

The designed inventory remains 1,636 public calls: 754 init and 882 validate, with 420 root-argument reuses and 4,488 distinct allocations. These are source-derived planned counts, not measured execution results.

The runner keeps every real allocation alive through the complete campaign. A reused root identifier must retain the exact preceding payload and original address. Changing argument order between init and validate follows those same objects. It does not install model bytes into an actual continuation.

Each root has complete payload tails and 64-byte guards at both ends. Every declared length is within that owned allocation. The host checks disjoint intervals and records all guarded before bytes before entering HIA. After a return, it records the full u64 result and every guarded after byte before guard or semantic assertions. Separate replay checks all attempts, returns, addresses, intervals, complete bytes, guards, tails and root histories, with zero additional subject calls.

Only the two public exports are invoked. The immutable memfd copy retains seals 15, the complete original three-object library, all four exports and the entire loaded text. Native verification binds the caller object, both unchanged original provider objects, complete metadata, only declared rel32 changes and complete standalone call graphs. The fixed reservation remains 65,536 with `3*(8+C)+4096`. Model import paths remain explicitly distinct from independently counted provider entries.

## Original workflow blocks

The following complete blocks in the behavior workflow were compared with the dedicated compile workflow at source 50d0. Their raw text is retained here.

| Block | Bytes | SHA256 |
| --- | ---: | --- |
| original-five-producers.txt | 2874 | `a6c62ede09ba43124f4fcbc21c109888e8f1aca7b888e63ab22157889cb5a7c3` |
| original-double-compile.txt | 2031 | `d0946d047fe3c417241dd2de5595f33927b04cef34c6806de7b525cac8b151e6` |
| original-static-receipt.txt | 15229 | `235b78b3a1821ea7cdc0ce2b3b560167a048375d54b8455e87538fc26230500d` |

All three comparisons are byte-for-byte equal. The original installation, source checkout and sparse materialization blocks were also unchanged. The new behavior workflow keeps the existing native gate loader and static checks, then adds preparation, ordinary subject calls and full replay.

The trigger and job guard both require the dedicated `codex/hia-task-pool-pair-behavior-normal-*` branch prefix. Permissions are contents-read, same-ref cancellation is disabled, and the job budget is 45 minutes. Always-run preservation and upload include all five producer directories, static component output, prepared source/inventory, command logs, complete actual root journals and partial failure artifacts.

## Remaining qualification

No source blocker beyond the two corrected findings was identified in the reviewed scope. That conclusion is not an execution PASS. Python AST, actual inventory generation, fresh native build, all 1,636 actual returns, 420 actual reuses and complete replay must still produce their own same-source evidence.

All carried physical addresses remain integer data. Host behavior cannot authenticate firmware provenance, grant unique live pool ownership, make old single-pool VM/usercopy consumers compatible, activate tasks, prove full-image stacks or establish full Linux parity. Those gates remain open.
