# Mixed-prelink source CI: original 936 author failure

This directory preserves [run 49435930921](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49435930921), [job 152172756576](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49435930921/job/152172756576), at source `936573f924410ff471df466577b94606091c9b0a`, tree `02b7c82f7a770d9837387d66c0fef1a45a901202`. The completed job failed. No production source, compiler, gate, stack budget or workflow is changed by this evidence.

## Actual result

The original Core bootstrap passed and reproduced the unchanged 673,903-byte compiler, SHA256 `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`. The first `author-0` subprocess then returned 1. The outer failure was the unchanged `assert result.returncode == 0, (label, receipt)` in the command recorder. Its stdout was empty.

The nested stderr is retained by the original job as `build/tls-mixed-prelink-source/gate/author-0.stderr`: 2,262 bytes, SHA256 `77293b69b6440c5b263a3655fac4f3e9419d20bc0c10d8a0620cb2620bd766b1`. The job log printed the identity but not its contents. This evidence does not guess the nested rejection. Exact original stderr readback is a separate pending diagnostic, `d9c1b326918ba80b5a8c25187f39a14fdf65456b`; its authored source is not a diagnostic PASS.

Source-backed control-flow inspection establishes that the second author command, author-result equality/shape checks, both gate source compiles, object checks, stack measurement and shared linking were not reached. The prior candidate's C=21,160 and required=67,600 remain historical values for that earlier object. **936 has no observed new C or required stack bound.** There were zero gate/provider/guest executions.

## Retained original evidence

The complete API job log is 122,745 UTF-8 bytes, SHA256 `186266c9ecdea17b63dfe60a7eadbc08749ddd908e2d987d258851e9454d12b3`. Its bootstrap JSON is copied after removing only timestamp prefixes. The timestamped outer traceback is retained separately. Original run/source API JSON, normalized connector job/artifact metadata, five focused source identities, failure receipt, and the observed-versus-pending progress record are also included.

The original upload log and API agree on [artifact 16830852492](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49435930921/artifacts/16830852492): 2,032,526 bytes, SHA256 `b9691263f580c9ab3970d0780ef3653e9dc28c29a3fc1ef9148ac61ecb3c6bb4`; the upload action reported 61 files. This evidence collector has not independently read or hashed that ZIP or its members. Those limitations are explicit in `report.json`. The original complete ZIP remains in Actions pending the separate fixed-artifact readback.

Collection used read-only GitHub APIs and text/JSON comparison. It ran no repository program, author, compiler, native subject or guest and moved no refs. Compiler limits, all original checks, the 65,536-byte stack budget and `3 * (8 + C) + 4096` policy remain unchanged. Mixed-graph admission, default syscall 158, runtime qualification and full Linux acceptance remain HOLD.
