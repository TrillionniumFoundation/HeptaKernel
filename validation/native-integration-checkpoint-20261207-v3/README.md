# Published integration checkpoint after native PF, IO and openat

The exact published source tree at
`3cb9859b9a576dd2a44244b4ce8167988db90453` contains **283 HIA sources and
40 non-HIA target source files** under `src` and `arch`. The closure checker
returns **HOLD**: all 17 full gates, all 422 complete syscall obligations and
all 347 source-family obligations remain pending. No full status is promoted.

This progress-only ledger update adds five completed bounded increments from
four already published commits:

| Commit | Increment |
| --- | --- |
| `663fdfe` | Canonical F_DUPFD/F_DUPFD_CLOEXEC; separate native raw capture through actual exec/reexec |
| `8ffa543` | Direct native CPL3 page-fault capture and bounded demand-zero; two exploratory architectural failures remain explicit |
| `13571cf` | One-call read/write admission, copy and canonical publication |
| `3cb9859` | One-call openat allocation, O_TRUNC and executable-pin checks through actual exec/reexec |

The snapshot is materialized directly from exact Git objects: every published
target source, every ledger-referenced implementation/evidence file and the
unchanged closure scripts. There are **389 published Git files plus the one
progress-only ledger override**, totaling **7,337,399 bytes**. Each original
Git OID, mode, length and SHA-256 is retained in `snapshot-files.json`; the
override has its own explicit origin and no fabricated Git identity. Parallel
unpublished exec-IO, positional-IO and scalar-linking work is excluded.

The source-family obligations, all gate/syscall statuses, baseline, scope,
completion rule and both full-completion flags are unchanged. The 12 malformed
manifest controls are rejected, and the false-completion control stays HOLD.
These are mechanical ledger checks and add no compiler, target or VM execution
credit. The temporary snapshot was removed after its reports were retained.

Reproduce in a checkout containing the recorded commit and this ledger version:

```sh
python3 validation/native-integration-checkpoint-20261207-v3/checkpoint.py \
  --root . --manifest compatibility/coverage.json \
  --output /tmp/heptakernel-progress-v3
```

`receipt.json` records the exact commands and hashes. The unchanged closure
checker remains a prerequisite checker, not proof of Linux semantics or HIA
safety. Remote CI success is not claimed. Scheduler/process lifetime, complete
memory and concurrency, full ABI/VFS/storage, networking and driver coverage,
security, upstream tests and whole-system workloads still require substantive
implementation and qualification on a common candidate.
