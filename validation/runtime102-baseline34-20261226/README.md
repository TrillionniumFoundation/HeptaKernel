# Runtime102 baseline34 execution evidence

One actual producer job on ai395 executed the complete candidate-specific
baseline34 campaign and its saved replay. Its final state is successful,
exit code 0, with no timeout, cancellation, automatic retry or truncated logs.

| Measurement | Observed result |
| --- | ---: |
| Writable ordinary boots | 12 |
| Readonly ordinary boots | 12 |
| Process exit boots | 6 |
| PIT service boots | 4 |
| Total boots | 34 |
| Syscall entries | 1,074 |
| Completed returns | 1,068 |
| Timer hardware interrupts | 720 |
| Saved cases independently reread | 34 |
| Additional guest executions during replay | 0 |

`execution-evidence.json` contains the exact launch, original source commit,
candidate/baseline identities, all case verdicts and counts, tool/source roles,
full small process logs, and the full-report identity. `process-final-state.json`
is the authoritative host job terminal-state receipt. `saved-replay.json` is the
producer's complete saved-observation readback result.

The original full report and all 6,187 inventoried files remain on ai395 under
`/tmp/heptakernel-6bd13af-20261226-runtime102-baseline34-r1`.
The original report is 26,604,330 bytes, SHA-256
`b906438d28e2e69717daa8703bc6e1b5be33d5839b373d0ba60d1ef2ade25a4e`.
The recorded compressed report is a report-only copy and does not contain all
raw artifacts. These committed receipts summarize the actual run; full replay
still requires the original files and their recorded dependencies.

The tested image is the 2,519,212-byte fault-controls runtime102 executable,
SHA-256 `11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
The 34 boots are cases within four workflow targets, not 34 of the 83 targets.
The aggregate claims only `full_baseline34_matrix_qualified: true`.
`full_runtime_consumer_matrix_qualified`, `runtime_qualified` and
`default_profile_changed` remain false, and full Linux acceptance remains HOLD.

See [the consumer guide](../../docs/disk-init-fault-controls-consumer-matrix.md)
for the exact reproduction and saved-replay commands.
