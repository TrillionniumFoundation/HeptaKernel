# Fixed f10 complete raw decode: actual observation

The new restricted decoder `de1e97e3` completed once as original terminal `bf6ade`, exit 0, with complete redirected stdout and empty stderr. Its complete 1,528,942-byte report is `9ae015fd96a3c5c2d32047afc89cd28135b1e7f1`. The earlier [source packet](../../ready-selector-f10-data-decode-source-8180/README.md) remains a historical source-only snapshot; this directory contains the later actual observation.

## Observed coverage

The fixed f10 interval [25073,27612) contains all **400 instructions and 2,539 bytes**. The complete syntactic graph has **409 edges**: 403 internal continuations, three external calls and three returns. Every internal predecessor and all instruction starts are accounted for. A call's internal fallthrough is conditional on the callee returning normally to that exact continuation.

| Call offset | Fixed destination | Normal continuation |
| --- | --- | --- |
| 27047 | f38 at 70373 | 27052 |
| 27404 | f11 at 18083 | 27409 |
| 27530 | f12 at 22013 | 27535 |

The saved listing agrees for all 400 records after the one previously fixed f13-to-f38 relative call transformation at 27047. The other 399 rows are unchanged. The function has no direct checked shift, LOCK, MFENCE or UD2 instruction. Its three returns are 27445, 27571 and 27611. All **421 data refusal controls** were observed: 400 truncated-instruction cases and 21 restricted-profile/listing/control cases. These controls change temporary input metadata; no target binary is executed.

## Retained evidence

- [Complete new report](f10-decoded-report.json), [original execution and output transport](original-execution.json), and complete [stdout](decode-01.stdout) / [stderr](decode-01.stderr).
- [ROOT saved-data review](root-saved-data-review.json) reconstructs every raw byte, graph edge, predecessor and signed call destination from the saved result, binds the complete source function and unique original terminal, and retains its own corrected metadata-field assertion.
- [Independent source review](independent-source-review.json) covers all source additions, inherited decoder parts, input identities and the frozen first-call recipe.
- [Independent saved-data review](independent-review/saved-data-review.json) binds the actual result and original execution to 11 complete immutable files totaling 2,612,303 bytes, including exact integer operand comparisons and all original listing lines.
- [Shared input custody](shared-input-custody.json) names the exact five members in the already adopted f11 archive. The complete f10 input bytes are identical; the existing archive is reused.
- [Corrected source dispatch contract](../../ready-selector-f10-source-dispatch-8180/dispatch-contract.json) gives seven normal-source routes. A successful preempt route has two direct calls, of which at most one has atomic/read/write effects; f38 separately declares a trap effect.

The report initially exceeded the tool's single-output transport cap. Two later whole-pin-checked data reads recovered its complete byte ranges; their concatenation and full identity match the published report. The original truncated capture, exact omission notice and both later original read receipts remain in the execution record. The decoder was not rerun.

## Qualification

This observation establishes a complete restricted raw decoding and saved-listing relation for the fixed object and function. It does not establish f10 value semantics, the three callee ABIs or effects, any callee's normal return, atomicity, memory ordering, runtime mappings, guest boot or whole-kernel correctness. All 17 whole-system completion gates remain open. No compiler, old decoder, target object, emulator or guest was invoked by this observation.
