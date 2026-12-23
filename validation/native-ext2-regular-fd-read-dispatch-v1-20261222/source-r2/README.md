# Routed regular read: preserved R2 source checkpoint

This capsule preserves the exact source revision published at commit 77c4183f3036b3987338df1fb0da7e81371bb76f. The root checkpoint is Git blob 0a480eb829bf14f2dd1cb3eb89eda1bf34b92b6c; that identifier is a blob, not a commit.

## Preserved scope

The archive contains all 363 immutable source files and their modes, the 57 files actually read by the original source audit, the preparation-r2, source-audit-r2 and code-publication-r2 directories, and the complete durable records and stdout/stderr of these three existing desktop jobs:

- preparation: 1a2a1064759-d253-f2de
- actual source IR audit: 1a2a106c526-d253-f2ec
- source publication staging: 1a2a1085934-d253-f333

All three original jobs completed with exit 0. The audit ran eight source tests, 905 selector vectors, 1,333 dispatch IR rows, 678 imported-reader IR calls, 336 retained Python entry-model rows, 27 priority vectors and five lifecycle vectors. The 1,669-row retained matrix did not enter directory_type. A separate new 135-vector error matrix and three deliberately wrong IR controls cover the compacted directory-only branch; five earlier route/offset mutants remain separate. These are interpreted source/model results, with explicit modeled helper boundaries.

The earlier independent 14-test model/source run is preserved under models-r1 and is not rerun or counted again here. No HIA compiler, decoder, ABI gate, native subject or guest was invoked during this packaging step.

## Exact source revision and its limits

The R2 module has 128 functions, 595 blocks and a conservative 3,852 nonempty indented IR lines. Only the dispatcher's three pure directory-error blocks become two. Earlier full-width routing restricts this kind-2 branch to 1, 18, 19, 20 and 77: 19 yields EISDIR, 77 EINVAL, and 1/18/20 EBADF. Fourteen SSA definitions and one block parameter are removed.

The complete R2 source expands byte-for-byte to the prior 244,909-byte R1 routed module, and that module inverses byte-for-byte to the seek parent. All 127 other R1 functions and all 126 otherwise unchanged seek-parent functions retain their full bytes. The ABI's behavioral structure is unchanged; only source identity, source capacity counts and explicit stack-compaction provenance differ. Root shapes, imports, error ordering, full-width number handling and refusal preservation remain fixed.

The original linked R1 graph failed its unchanged stack policy: replay required 65,824 bytes, above 65,536. Its source and failed result are preserved, and the root checkpoint retains the original failure status and complete stderr. This source-only capsule gives no recovered-stack credit. A fresh complete all-export graph must still establish 3 * (complete_body_bound + 8) + 4096 <= 65536.

## Independent text review

read-only-review-r2 retains an independent whole-source/AST/ABI comparison, the exact old/new blocks and the complete five prior source files. Its job 1a2a10ad6a4-d253-f380 passed without importing project modules or invoking tests, compilers, decoders, gates, native code or guests.

The initial reviewer job 1a2a10a63d1-d253-f378 failed because its text adapter incorrectly required an extra blank line after a complete AST method. Its original failure and partial files are preserved under read-only-review-r1 and review-jobs. The corrected reviewer removes the exact method span; it does not change project source.

## Integrity and reuse

archive-index.json enumerates every safe regular-file/directory member with exact size, SHA-256, Git blob identity and mode. readback.json records a complete in-order archive reread and exact comparison against every staged original. Both source revisions and all original task/job records are checked unchanged after packaging. The archive preserves original absolute report contents; it does not rewrite receipts to another checkout.

The archive PASS denotes byte/mode preservation only. This capsule grants no native execution, kernel-default adoption, privileged transfer, device lifetime or full-Linux acceptance. The repository's overall acceptance remains HOLD.
