# Preserved preparation with a plan-name mismatch

The l-02 scene is retained unchanged. Its new copy/AST preparation ran once, initial 3786b7/session69038 to b4f7f4 exit0. It copied 45 fixed inputs plus observer and plan (47 files, 19,552,313 bytes), checked literal producer/peer metadata and AST declarations, and completed whole source/copy/host after-reads. This does not establish that the observer accepts the plan.

Before any observer invocation, K found that plan d4f47658a88b470f0ccc951acfa7b63e2be16280 used the name fixed-first-f10-callee-composition-typed-constant-revision while observer cfd478237698248fc4f5c806602d3011e4533c24 requires the exact name fixed-first-f10-callee-composition. ROOT confirmed the mismatch. The preparer did not check this name field. Consequently the preparation is not eligible for an observation gate despite its successful limited checks.

Observer cfd478 and module edf5a4c565f402ad67255017ba0a9b705d3670ae were invoked zero times in this scene. No failed observer result is invented. Original preparation stdout397B, empty stderr, full report, bootstrap and capture tool returns are preserved. New read-only capture5e653a/session9399 to f1a108 exit0 verified all47 copies and absent observation paths.

The next plan restores the required literal name and uses a fresh l-03 directory. This history is not overwritten, and neither an old producer nor this observer is replayed. No target, compiler, guest, owner/loading path or ref update occurs.
