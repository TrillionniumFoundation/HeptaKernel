# Runtime102 original PMM10 campaign: actual execution

All ten original PMM cases passed on the unchanged runtime102 image: four
positive RAM configurations and one early-memory refusal on each of `pc` and
`q35`. The complete saved-artifact replay also passed, with zero additional
guest, compiler or native-host executions.

| Observation | Actual total |
| --- | ---: |
| Boots / saved snapshots | 10 / 18 |
| Syscalls / completed returns | 616 / 616 |
| Original retained-copy corruption controls | 428 |
| Native PMM initializations / user-memory claims | 8 / 8 |
| Allocated user pages / stack pages | 48 / 8 |
| Hardware CPL3 interrupts / additional idle interrupts | 1,505 / 70 |
| Module-bearing cases / early-memory refusals | 4 / 2 |
| Page frees | 0 |

The authoritative `ai395` job `1a2b461f638-d253-35048` exited zero after
357.9666189899872 seconds. The one launch used key
`hk-6bd13-runtime102-pmm10-r1` and source commit
`f91f3425b37a814588476b7ef24c0d9181e4fce6`. `execution-evidence.json` retains
the exact launch command, source identities, all ten case counts and report
identities, full small stdout and empty driver stderr. The outer launcher wrote
one newline to its stderr; the authoritative final process state retains this
fact separately. No retry or historical-report rewrite occurred.

## Original retained artifacts

The complete 13,698,393-byte report remains on `ai395` at
`/tmp/heptakernel-6bd13af-20261226-runtime102-pmm10-r1/report.json`, SHA-256
`8c60e8f8f0b4c210eecd36c2b8711cb66210d0d318a1584999b14635446dbec9`.
The same directory retains all 2,513 artifact files and 616 frozen source
identities. `process-final-state.json` and `saved-replay.json` record terminal
publication and the complete original observation replay.

A deterministic report-only gzip is retained at
`/tmp/heptakernel-6bd13af-evidence-20261226/pmm10-r1/report.json.gz`:
823,462 bytes, SHA-256
`db9a36e9ebd2eb44ea08ad9223ab2b8b59484014831ede7bf93f561d1d9e0cc8`.
It does not include the raw per-case corpus. The 31,222-byte compact execution
evidence was transferred byte-exactly, SHA-256
`aeeb8f0f515913acba17d7625912f748eec08a7bb1c8f1d15838a846b06e3393`.

## Scope

`full_pmm10_matrix_qualified` is true. The general runtime, complete consumer
matrix, production default, physical reclamation, initial-six-frame release,
general recovery and scheduler/SMP gates remain false; whole-Linux acceptance
remains `HOLD`. Ten is the guest-case count for one existing workflow target;
it is not a count to subtract from the 83-target inventory.
