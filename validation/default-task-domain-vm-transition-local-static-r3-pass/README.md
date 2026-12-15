# R3 complete local standalone static pass

The complete eight-object transition build at `fd33d31e6142c6984cd6453ffd46d246c44e92d9` returned zero after 219.861204748 seconds. All 44 object compilations, eight original gates and fifteen complete export call-graph analyses passed. No subject entry was called; original compiler and gate loaders did run.

The fixed policy remains `3 × (C + 8) + 4096 ≤ 65536`. The measured transition prepare C is 20184, requiring 64672 bytes; validate C is 20216, requiring 64768. Their R2 requirements were 66976 and 67072, respectively. The exact map split removes 2304 required bytes from each path without changing the budget or original provider bodies. The largest requirement across all fifteen exports is state_init at 65104 bytes.

The final graph contains eight objects, 26 ABI records, fourteen relocations, fifteen exports and 8576 metadata bytes. The actual linked library SHA256 is `6fcb8e959fb1262caf354a425f865d937f2e881d0f651bd2c0f7747599805fdb`. Exact object identities and all fifteen bounds are in [root-report.json](root-report.json); the original [standalone-stack.json](standalone-stack.json), [complete-reread.json](complete-reread.json), [command.json](command.json), stdout and stderr are retained unchanged.

## Complete original evidence

Concatenate [the thirteen ordered parts](parts/index.json) into the original xz tar archive. It is 6412036 bytes with SHA256 `d3b9d0940380ba000953c355562be51c5f4761fbdd7ca39bb7d3cbd026353192`. It contains 2114 payload files, 59138671 uncompressed payload bytes, and its complete MANIFEST.json. Every payload byte and mode was reread from the archive and all ordered parts reconstructed exactly. The archive includes all 1868 native output files, all 233 materialized source files, full original command/streams, source preflight and the executing preservation/materialization scripts. The complete original producer ZIP remains independently preserved in the earlier efcb failure archive; no new producer bootstrap is claimed here.

The complete independent six-file source peer is retained at [R3 package peer](../default-task-domain-vm-transition-r3-package-peer/README.md). Its source-only PENDING statements retain their original time and scope. This measured pass supersedes only the R3 standalone stack blocker, preserving all prior R2/efcb failures.

## Remaining qualification

Cold run [49515567291](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49515567291) was still queued at this checkpoint. No current ordinary host invocation, resident fit, full-image four-stack proof, physical commit, TLS guest or syscall completion is inferred. The eight host pins remain PENDING until the subsequent source change binds these actual identities and the complete ordinary campaign runs. Full Linux acceptance remains HOLD, full_rewrite=false, with 38/422 syscalls IN_PROGRESS, 384 NOT_IMPLEMENTED, 347 source obligations and 17 acceptance gates.
