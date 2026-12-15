# c5 local build: complete interruption record

The actual attempt began at 2026-12-15T09:28:21.219351Z on production c5dbcc5575e814807cdb9715975d95c014b3a900. The execution transport disconnected. On recovery, the exact original command record still had status RUNNING and no exit/end fields. No matching candidate or original-producer process remained. The builder's initial FAIL report had no error field, no complete graph and no standalone-stack.json. The precise termination cause and actual exit code remain unknown; this is neither a measured stack failure nor a static PASS.

All existing bytes were preserved unchanged: 233 Git-verified source files, 1,805 partial native outputs, the original command/stdout/stderr, complete source preflight, exact materializer/runner and source tree. [observation.json](observation.json) records the observed boundary. Completed compiler/gate totals are not inferred from partial output files. The old original producer ZIP is already retained in the complete efcb archive and is referenced by its exact SHA256.

[parts/index.json](parts/index.json) reconstructs the complete 6,303,496-byte archive, SHA256 8e8b8c46e559d35ba1b3134230307b47bf0c9e618299ecf9a065d694cae95a21. Its thirteen ordered parts and all 2,051 payload files / 56,118,529 bytes, including all modes, were reread. [complete-manifest.json.gz](complete-manifest.json.gz) contains every file identity. No missing observation is treated as a successful call, failed bound or zero execution count.

All eight current host pins remain PENDING. Full Linux acceptance stays HOLD. A new complete build must use a separate output directory so that its result cannot overwrite this original attempt.
