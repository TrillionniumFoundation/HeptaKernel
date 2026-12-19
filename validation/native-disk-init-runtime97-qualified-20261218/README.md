# Runtime97: completed original workflow and main integration

The original workflow at source `61aaef44a4035141cdaa0827238610fbf999b045`
completed successfully. Main was fast-forwarded from
`f8ce0c5735ae205ab2dbed322b23fd831409a915` to this exact tested source after
checking ancestry and the expected remote head. The second parent preserves
the runtime95 report and complete input-manifest recovery; the first-parent
lineage preserves runtime96 and its original implementations.

- Workflow: https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50306654656
- Original job: https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50306654656/job/155174041449
- Source: https://github.com/TrillionniumFoundation/HeptaKernel/commit/61aaef44a4035141cdaa0827238610fbf999b045

## Original execution result

| Measurement | Original result |
| --- | ---: |
| Native objects | 97 |
| Preserved immediate predecessor objects | 96 |
| Assembly CALL sites | 26 |
| Focused campaigns | 27, all PASS |
| Actual guest boots | 42 |
| Actual syscalls | 1,074 |
| Completed returns | 1,068 |
| Boot stack required / reserved | 65,056 / 65,536 bytes |
| Fault stack required / reserved | 16,048 / 16,384 bytes |
| Exit and callback stack required / reserved | 172,048 / 262,144 bytes |

The unchanged stack rule is three times the exact machine-code bound plus
4,096 bytes. The normal, process, readonly and timer campaigns account for
12, 6, 12 and 4 boots; CR3 refusal and terminal-stop campaigns each add four.
The six process terminations account for the difference between calls and
completed returns.

The final original log records the canonical qualification report as
51,944,531 bytes with SHA-256
`e59e28a43938b9e468f366e9899bfcea75a285f16108d5238b0cf1265bfd5392`.
It resides at `build/import-prepare-ci/report.json` inside original artifact
`17248453399`. GitHub reports the complete artifact as 770,337,513 bytes,
SHA-256 `3b6a3024bc8ce29f0a59d21e89658664c413b40f60b1704f80577a4b44e4aa25`.

## Retained evidence and scope

`original-workflow.log.xz` contains the complete UTF-8 log returned by the
GitHub job-log API. Its decompressed size is 220,423 bytes and its SHA-256 is
`d7371d144aa06faa52d0b0f47b36ac7ebcb80d9610ca6ef314f476c837db6cbe`.
`original-job-status.json` retains every returned step conclusion.
`qualification-summary.json` binds the exact source, original counts, log and
artifact identities. The completed run and every step report success; the
workflow has no failure-suppression setting.

This publication reads the completed original job; it performs no new native
or guest executions. The canonical report identity above is the identity
reported by the original qualifier, not a claim that the complete execution
artifact was independently extracted for this publication. Historical
component, transport and static-only results keep their original scope.

The separate 82-target current-image matrix is tracked at
https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50422014620 .
Its result is not inferred from these 27 focused campaigns. Full Linux
acceptance and complete HIA source closure remain HOLD.
