# Runtime102 original owned20 campaign: actual execution

The unchanged runtime102 image passed all 20 original owned-consumer cases on
`pc` and `q35`: four cases each for fstat, positional I/O, stat, pathname and
open. The aggregate observed 670 syscalls and 670 completed returns, including
198 errno results and 39,132 native copied bytes. Complete comparisons covered
491,520 initial user-frame bytes, 245,760 anonymous physical bytes and 107,200
return-register bytes. The original producer's complete saved-artifact replay
also passed, including all 60 retained anonymous frames, with zero additional
guest, compiler or native-host executions.

The authoritative `ai395` job `1a2b4719e56-d253-35426` exited zero after
343.96812012400187 seconds. Its sole launch used idempotency key
`hk-6bd13-runtime102-owned20-r1` and source commit
`db112b8f6e83f18fd5a9e77be03ea4722651f8e6`. Exact commands, source identities,
individual case counts and complete small logs are in `execution-evidence.json`.
Driver stderr was empty; the outer launcher emitted one newline.
`process-final-state.json` retains the authoritative durable process state.

## Original retained evidence

The complete 14,467,330-byte aggregate remains on `ai395` at
`/tmp/heptakernel-6bd13af-20261226-runtime102-owned20-r1/report.json`, SHA-256
`8c75edeeb01f190e0762946143304724edc651077900623e4163edda46dc615b`.
Its original case corpus retains 4,015 artifacts and 636 source identities.
The compact 43,873-byte evidence was transferred byte-exactly, SHA-256
`24e4671641210565b0f0f62510f79a225aadfc1672cbf63620aff9b292138d7a`.

A deterministic report-only gzip remains at
`/tmp/heptakernel-6bd13af-evidence-20261226/owned20-r1/report.json.gz`:
956,281 bytes, SHA-256
`75cf87885abd4530e3b19f7ffd096eb0bed22d79aebaa8a12c0365229a13394d`.
It does not contain the separate raw case corpus.

## Scope

`full_owned20_matrix_qualified` is true. The frozen-open behavior, original
complete observers and initial six-frame retention remain explicit. This
adapter executes the original case stimuli and observation bodies; it does
not claim execution of the original standalone consumer mains. These 20 guest
cases cover five existing workflow targets. The 83-target inventory is a
different count. Complete-runtime, default-profile, general usercopy,
supervisor recovery, scheduler/SMP and initial six-frame release gates remain
false; whole-Linux acceptance remains `HOLD`.
