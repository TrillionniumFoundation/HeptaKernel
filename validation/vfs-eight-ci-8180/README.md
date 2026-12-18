# Eight-provider original-tool CI qualification

This finite workflow qualifies the HIA VFS provider replacements against the saved original toolchain and unchanged original stack analyzer.

## Execution

A push on `codex/hia-shared-vm-8180` changing `validation/vfs-eight-ci-8180/trigger.json` starts one fresh GitHub Actions job. There is no schedule and no automatic retry. The checked-out commit is the triggering commit, and all project inputs are enumerated by complete byte length, SHA-256 and Git blob identity in `control-plan.json`.

The root controller copies the fixed input list into an isolated checkout and runs the three reviewed phases under UID/GID 1000:

1. Restore all five complete saved archives and nine original linker/decoder libraries as inert files. This preserves the previous views4 failure while explicitly admitting only its successful original04 pair, plus the four successful profiles4 pairs.
2. Compile the corrected owner, RAM and RWF HIA sources twice each with the original qualified views compiler. Each complete pair must be identical and satisfy the unchanged canonical object reader.
3. Fill only the sixteen explicitly unknown output identities and the actual triggering commit in the stack plan. Link the original99 graph with eight replacements, preserve complete original-tool streams, decode the complete linked text, and run the unchanged thirteen-root stack analysis.

The data phase, compiler phase and link/stack phase have finite wall limits of 600, 850 and 900 seconds. The project-file budget is 128 MiB across the six isolated roots plus the actual Python executable; each member is bounded by 64 MiB. The preparation reader additionally charges all five original TAR extents.

## Complete evidence retention

The controller preserves worker roots by renaming them beneath the artifact directory, retaining original file bytes. Before the exporter runs, the workflow verifies that no UID1000 worker remains in the isolated container. The exporter creates a complete gzip/TAR archive, verifies every original member and gzip completion, then publishes bounded canonical base64 parts and a complete manifest as Git blobs. It does not move a branch reference. Only this final exporter step receives a GitHub token; qualification workers receive only their exact pinned environment.

A downloadable Actions artifact is also retained. A failed phase remains a failed phase: saved successful subsets and source-only review records do not change the original campaign status.

## Acceptance boundaries

Controller completion, successful compilation, successful linking and thirteen-root stack admission are distinct observations. New pass claims require actual complete reports. Guest boot, syscall behavior, architecture and driver coverage remain separate qualification work. This campaign does not by itself establish a complete Linux rewrite.
