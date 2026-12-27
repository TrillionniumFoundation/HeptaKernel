# Native bitmap-shift evidence

The [execution and reproduction note](../../docs/native-linux-bitmap-shift-v1-20261227.md)
describes the unchanged HIA candidate, 55,448 correct-component native calls,
five detected compiled controls, complete replay and remaining integration.

`report.json` is the accepted native-r2 execution report. `saved-replay.json`
is its fresh-process replay. `guarded-replay-and-controls.json` records another
replay with subject compilation and loading blocked and all 25 tests passing.

`prior-reader-review.json` preserves the initial independent findings;
`reader-review-closure.json` records their fixes and the fresh r2 campaign.
Only r2 contributes to the accepted execution counts.

`raw-evidence.tar.xz` retains complete execution and replay dependencies.
`archive-manifest.json` maps each member to its original path, mode, size and
SHA-256. `archive-verification.json` records complete member readback.

The archive preserves absolute execution identities under `original/`. Restore
that layout in a fresh isolated filesystem when replaying the historical
report, or use the documented Make targets to generate a new campaign.

This component contributes no guest executions and leaves full Linux acceptance
at `HOLD`.
