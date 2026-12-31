# Complete runtime105 static diagnostic in CI

The `hia-runtime105-static-diagnostic-v1.yml` workflow runs the already published
failed-run restorer and image replay on an independent hosted worker. It addresses
the outstanding complete composition and four-stack-proof execution gate after
the runtime105 ELF32 container reader was repaired.

The workflow binds the exact artifact **18310076399**, from original run
**52903257961**, to its complete ZIP SHA-256 and both original member identities.
The unchanged restorer then validates all 34,214 archive members, all
1,064,088,072 payload bytes, complete XZ/tar endings, and restored bytes and modes.
It preserves the original runtime105 `FAIL` report.

The selected current checkout is moved out of the archived source root before
replay. The original source directory must contain only that newly created
checkout and is left empty by the move; unexpected contents stop the workflow.
The replay restores the original 617-file source closure and overlays only the
current runtime105 builder, following its existing byte checks. The current
workflow and four selected Python files are checked against the triggering Git
commit and copied into the diagnostic evidence.

The existing read-only execution observer permits only the original pinned
`nm` and `objdump` forms. Complete ELF64/ELF32 composition, physical transport
binding and all four synchronous stack proofs must return successfully. The
final gate requires 105 native regions in each stack report, 29 bound assembly
calls, unchanged original images and reports, zero HIA compiler invocations,
zero native subject calls and zero guest executions. Original tool-byte
requirements remain active; a changed Debian package is an error.

Both restoration and replay retain exact stdout, stderr, exit status and
`/usr/bin/time -v` resource observations. Before/after cgroup and process-limit
snapshots support diagnosis of a resource-related termination without presuming
the cause of the earlier exit 137. Available reports, decoder streams and current
source bytes are uploaded even after failure. The artifact is the outcome of that
specific run; workflow publication alone is not a completed replay.

This workflow executes no HIA kernel or guest, does not relink the images, and
does not change the production default or successful-checkpoint admission.
A successful diagnostic establishes the static gate for the archived images.
Fresh runtime105 production composition, its full guest matrix and default
adoption retain their own requirements.
