# Complete pinned Linux leaf accounting: 659 source-family obligations

## Result

The source-family ledger now assigns every one of the pinned Linux tree's **96,081 tracked leaves** exactly once. The previous 347 subtree obligations covered 61,820 leaves. This change adds 312 obligations covering the omitted 34,261 leaves: 33,862 in 17 omitted top-level directories, 382 direct leaves in the seven previously represented directories, and 17 repository-root leaves.

The new total is **635 subtree families and 24 direct-leaf buckets, or 659 obligations**. Every original row, implementation path, evidence entry and status is preserved. The 312 additions are `NOT_IMPLEMENTED`, giving four `IN_PROGRESS` and 655 `NOT_IMPLEMENTED`. The 17 whole-system gates and 422 syscall rows retain their previous statuses.

## Implementation

`tools/linux_source_family_inventory.py` verifies the existing fixed commit and compressed tracked-tree archive, reconstructs the original tree identities, derives the complete family partition, and inserts missing rows without rewriting the existing coverage text. This preserves large integer literals and all prior evidence checkpoints exactly. The generated descriptors are committed in `compatibility/linux-source-families.json`.

`tools/check_closure.py` binds those descriptors to the fixed Linux tree and refuses missing roots, removed direct-leaf buckets, altered selection values, boolean values substituted for integer counts, changed archive identities and rescoping of legacy rows. Opaque symlinks remain tracked leaves; their contents are not followed.

## Actual qualification

The sole source-controls job was `1a2a5d913d7-d253-176a9`, with request digest `0e6741364570de28db0f478a7aba9d4a827641a165ef5488358edc672c424aa9`. Authoritative terminal state is exit 0, complete durable outer stdout 201 bytes and stderr 0 bytes, both at EOF.

The original [stderr](stderr.txt) records **16 unique inventory tests passing in 4.861 seconds**. The full closure control suite also passed: **16 malformed manifests rejected, 27 candidate-binding controls and one false-completion claim held**. All 13 declared physical inputs had identical full contents and modes before and after. The exact original [report](report.json), [input manifest](preparation/inputs.json), complete tool responses and all 13 source-job durable files are retained here. The 132 Git operations are confined to read-only root queries and isolated temporary fixture repositories.

The tests used coverage at the 26cb28a6 context, containing 128 prior checkpoints. Publication rebases the same eight exact insertion slices onto a44a18c3's 129-checkpoint coverage. Removing those slices restores the entire publication-parent file byte for byte. The qualified input is separately preserved as [qualified-coverage.json](qualified-coverage.json); the later signed-adapter checkpoint is retained without being represented as a new test run.

## Preparation history

An earlier preparation directory failed the complete-path check because the atomic writing tool created an extra sidecar lock. Its 13 declared source files matched, but the directory contained 14 files. That failed job and original directory are preserved. A new directory containing exactly the same 13 declared inputs passed preparation and the actual controls. No allowlist was loosened to ignore the extra file.

## Acceptance boundary

This increment closes omitted-leaf accounting in the source-family ledger. It adds zero native kernel execution, implements zero additional Linux behaviors and does not qualify a whole subsystem. `inventory_complete` and `full_rewrite_complete` remain false; full blob-content review, semantic Kconfig closure, all architecture ABIs and whole-system behavior remain open. The frozen design document records the original proposal; this directory records the actual subsequent result.
