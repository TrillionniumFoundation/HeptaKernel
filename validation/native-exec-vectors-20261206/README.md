# Native exec argument and environment qualification

The completed vector campaign passed on the sources in candidate
`a1eca2f8a4cace04f769d7badabc852151f7b87c`. The local worktree HEAD remained
`2f309f038b42934aed9b3c11c29a148c9b8efebc` while its historical-case reporter
fix was tested. `candidate-source-binding.json` independently reads all 125
frozen inputs from the candidate Git commit and verifies their SHA-256 hashes
against the actual completed report. No runtime source changed during the run.

## Completed evidence

The host campaign passed 148 argument/environment admission and exact layout
cases, 513 captured stack/RSP corruptions, two stale argument/environment body
refusals, two equivalent-input plans, three read-only request/state checks and
26 complete legacy plan comparisons against the compiled original parent
source. All three independently compiled negative controls were detected.
The existing native exec suite also passed its 1,685 checks.

The actual PC/Q35 campaign passed 18 vector workload observations and four
exact post-publication return-fault controls, checking 726 complete prepared
return frames. The same run separately rebuilt and executed 18 legacy exec
regressions and all 22 current non-exec O_TRUNC regressions. There are 62
completed guest executions in this campaign. The identical 3,247-byte ELF
also executed successfully with raw Linux execve; the report retains all 23
prefix calls, the actual vector inputs, exit status and final file bytes.

The current O_TRUNC manifest contains `name-error-before-capacity` instead of
the historical `capacity-before-name` case. The report explicitly lists this
addition and removal. Historical image equality is compared only where both
manifests contain the same case; all 11 current cases still run on both
machines. The original historical archives are unchanged.

`guest-report.json.gz` is the exact completed report. `guest-artifacts.tar.xz`
retains the actual inputs, HIA objects, linked images, Linux/guest reports,
serial logs, interrupt traces and binary frame records. It also includes the
component archives captured before later build configurations overwrote shared
paths. `native-artifacts.tar.xz` retains the actual compiled host subjects,
parent subject and negative controls. `qualification.json` records artifact
hashes; `checkpoint.json` remains the earlier native-only checkpoint.

## Additional original-caller qualification

The unchanged single-argument workload was also executed through the default
native-return campaign, without `--vectors`. Its separate completed run passes
22 native-return observations with 726 complete prepared frames and another
40 actual legacy/non-exec regressions. All 125 frozen inputs again match
`a1eca2f8a4cace04f769d7badabc852151f7b87c`. The exact report and original
artifacts are retained in `legacy-native-return-report.json.gz` and
`legacy-native-return-artifacts.tar.xz`, with hashes in
`legacy-native-return-qualification.json`. These 62 additional executions
qualify the original caller mode after the shared reporter change.

## Preserved incomplete run

The preceding run stopped with a reporter `KeyError` after 40 guest
observations because the historical O_TRUNC case had been replaced.
`interrupted-historical-case-report.json.gz` retains its original `FAIL`
status, and the corresponding archive retains its original source and raw
observations. It is not counted as a completed qualification. Earlier local
runs lost to executor replacement are not substituted for these artifacts.

## Scope

The input snapshot and output stack remain one page each. This closes native
bounded argv/envp construction and its real file-exec handoff; it does not
establish general Linux argument limits, cross-page user-memory walking,
dynamic linking, complete auxiliary vectors, credentials, signals, SMP or
process teardown. Full Linux acceptance remains `HOLD`.

Reproduce with the two targets in `tools/vfs_exec_vectors.mk` and the locked
Core, kernel, user-frame compiler and QEMU inputs described in
`docs/vfs-exec-vectors.md`. GitHub Actions was triggered separately; queued
runs are not counted as successful executions in this qualification.
