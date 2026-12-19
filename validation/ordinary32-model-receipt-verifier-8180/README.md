# Ordinary32 original model receipt verification

`tools/verify_ordinary32_model_receipt.js` joins the complete saved files from the original model-data job to its exact server run and job records. The fixed invocation is run **50426370868**, job **155588832960**, attempt **1**, source head **87212a441f610a90d4e29c797c0a1b911977ecf3**.

The source has been independently reviewed and its JavaScript control suite executed. At publication, the actual original job remains queued. No successful original model receipt has been accepted.

## Interface

`verifyOrdinary32ModelReceipt(input, H)` receives six complete text fields: `run_json`, `jobs_json`, `log`, `request_text`, `plan_text`, and `reader_source`. The last three are admitted against exact full byte counts, SHA-256 and Git blob identities. Only the exact pinned model transport reader is evaluated. The owner supplies the existing whole-byte helpers `identityData`, `utf8Data`, `encode64Data` and `decode64Data`.

The verifier performs no network request. The owner must fetch the original server records and full job log through an authenticated read-only provider. Caller-supplied JSON alone is not proof of server provenance. A queued, failed, rerun, wrong-head or unfinished invocation is rejected before any saved receipt can qualify.

## What the join checks

The original first-attempt run and assigned job must be successful, with all four exact workflow steps ordered and every recorded step successful. The O32-MODEL reader must recover all ten required files completely, with both whole-file digests, exact inventory and final session frame. Missing files, independent failure markers and a truncated log cannot pass.

The complete CI report, start and terminal records must agree on one binder operation, one emitter operation and one summary finalization. All 27 fixed source inputs, the request and the actual Python executable must be reread unchanged. The original output inventory has nine files before its own final report; the exported inventory has ten. Five saved receipt identities must join to the actual transported bytes, and both model stdout/stderr files must be empty.

The binding must be CLOSED with all 24 plan/binder/model inputs, all 22 original source modules and their full plan selectors. The three input rereads are exactly post_binding, caller and pre_cleanup. All 22 private modules must be removed in reverse creation order, and all three controller modules in their original insertion order. The separate complete oracle source observation and its exit readback must agree.

The original frozen emitter's historical MODELS_NOT_BOUND field is retained. Its actual binding is established through the separate original binding receipt. Emitter and summary reports must agree on complete-stream byte counts and digest, case-family accounting, bridge-status distribution and the fixed finite limits.

## Exact large integers

Filesystem stat rows contain nanosecond integers above 2^53. Ordinary JavaScript JSON parsing can round these values, so the saved receipt parser retains large integers as BigInt. It rejects duplicate keys, exponents, floating-point values, negative zero, incomplete data and oversized/deep trees. Canonical serialization preserves every decimal digit and Python's Unicode scalar key order.

Saved JSON must reproduce Python's sorted, two-space-indented, ASCII-escaped representation plus its final newline. The binder's entire input-set digest is independently recomputed using sorted compact UTF-8 JSON with ASCII escaping disabled, matching the original binder. The admitted repository paths and fixed input keys are ASCII.

## Verification performed

The executable JavaScript control suite has **40 passing checks**: exact large integers and digest sensitivity, Unicode ordering, malformed JSON rejection, a complete synthetic ten-file receipt, independent semantic mutations, missing terminal and source-pin rejection, and refusal of the actual queued original API snapshot. The positive synthetic receipt contains 138,134 saved bytes and three invented model case counters; it is explicitly test data, not a model or GitHub result.

The controls execute no Python, AST compilation, model function, HIA compiler, native code or guest. The initial unpublished source parse caught two redundant strict-mode directives on functions with default parameters; those directives were removed before controls, and the retained development note records that correction.

## Result boundary

Success returns ORIGINAL_MODEL_DATA_VERIFIED. It establishes the joined original source-bound model receipts. The case stream itself was hashed by the original producer and was not archived or transferred, so this verifier does not recompute its digest from root bytes or reexecute original AST declarations. Native behavior, the real 32-provider graph, added wait4 coverage, the default image and full Linux acceptance remain separate gates.

Source, reproducible controls, exact control results and independent source review are published together. The original controller, binder, emitter, summary and workflow are unchanged.
