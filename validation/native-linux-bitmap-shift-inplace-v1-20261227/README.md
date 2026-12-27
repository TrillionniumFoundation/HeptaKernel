# Native in-place bitmap-shift evidence

The [execution note](../../docs/native-linux-bitmap-shift-inplace-v1-20261227.md)
describes the four new HIA exports, single mutable-span contract, source-locked
C oracle and remaining integration boundaries.

`report.json` is the accepted `native-r2` execution: 55,616 correct-component
HIA calls, 55,040 separate C-oracle calls and 18 witnesses against five
compiled incorrect providers. Probe and earlier campaign calls are excluded.

`saved-replay.json` is a fresh-process complete replay.
`guarded-replay-and-controls.json` records all 30 regression tests passing
with zero skips and a replay that blocks HIA/C compilation and library loads.
Only six static machine-text decoder processes are permitted during replay.

`raw-evidence.tar.xz` retains the accepted execution files, source and tool
identities, replay checks, and reproducibility inputs under historical paths
prefixed by `original/`. `archive-manifest.json` lists every member and
`archive-verification.json` records complete size, mode and SHA-256 readback.
Restore historical paths only in an isolated filesystem with the required
host runtime, or use the documented commands for a new campaign.

The published separate-source shift files remain unchanged. This new interface
adds no guest executions or default kernel integration; full Linux acceptance
remains `HOLD`.
