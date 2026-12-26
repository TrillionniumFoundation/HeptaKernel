# Runtime102 original memory16 campaign: actual execution

The unchanged runtime102 guest completed all 16 original stop, anonymous-memory,
mprotect and permission-fault cases on `pc` and `q35`, followed by the producer's
complete saved-artifact replay. Both phases passed. The campaign observed 280
syscalls and 280 completed returns, eight delivered exceptions and eight native
stop-report calls. Each of the four groups contains four boots.

The authoritative `ai395` process `1a2b4594ca8-d253-34e49` exited zero after
353.52211172999523 seconds. Its idempotency key was
`hk-6bd13-runtime102-memory16-r1`, and its source commit was
`efba7af21451ba1a6859b5cbdfecd07e0e2343e3`. No launch was retried. The complete
command, its source identities, all per-case counts and report identities, and
the complete 542-byte stdout and empty stderr are in `execution-evidence.json`.
`process-final-state.json` retains the authoritative durable terminal state;
`saved-replay.json` records zero new compiler, guest or native-host executions.

## Retained original evidence

The complete original report remains on `ai395` at
`/tmp/heptakernel-6bd13af-20261226-runtime102-memory16-r1/report.json`:

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Full aggregate report | 9,692,659 | `38615894a96db17dee9c6006c9c4b64c3382d079d81a8e4b55a8b8c79340e28f` |
| Deterministic report-only gzip | 706,026 | `4521cc2266554e5eeeeeee95fe3c79c30658154369a458366be0d46aa4b12518` |
| Compact execution evidence | 42,314 | `4aad0aa684ba3fb1beef760aa28b9e38e4ee2644dbd23f1e31636e891838fc5a` |

The gzip is retained at
`/tmp/heptakernel-6bd13af-evidence-20261226/memory16-r1/report.json.gz`.
It contains the aggregate report only. The original directory retains the full
3,234-artifact case corpus and 619 frozen source identities. Historical
runtime101 and runtime102 reports and original observer bodies were not changed.

## Qualified scope

`full_memory16_matrix_qualified` is true. `runtime_qualified`,
`full_runtime_consumer_matrix_qualified`, `default_profile_changed`,
`initial_six_frame_release_qualified`, `general_fault_recovery_qualified` and
`scheduler_or_smp_qualified` remain false; whole-Linux acceptance remains `HOLD`.
The observed native stop calls do not claim a direct trace of every internal
native call. These 16 cases cover four current workflow targets; 83 is the
workflow target count, not a total number of guest cases.
