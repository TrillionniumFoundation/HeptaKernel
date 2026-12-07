# Native repeated file-exec return evidence

The completed campaign in `report.json.gz` has status `PASS`: 28 native
PC/Q35 runs, 1,510 complete prepared frames and 16 separately executed
original-mode regressions. Three actual file publications occur in every
positive process, with generation/inode/physical-bank sequence
`2/alpha/A`, `3/beta/B`, `4/alpha/A`.

`artifacts.tar.xz` retains the original inputs, compiled HIA objects, linked
images, native return controls, Linux report, serial output, interrupt
traces and raw frame/publication records from that actual run. It includes
the original-mode component archive saved before native-mode builds
overwrote shared output paths. `qualification.json` records archive and
report hashes.

The previously retained `progress-report.json.gz` remains `PARTIAL`; its
16 guest runs and 966 frames are separate observations, preserved with their
original artifacts. They are not substituted for the completed campaign.

The exact completed command is recorded by the source/runtime identities in
the report and is reproducible through `tools/vfs_native_reexec_return.mk`.
The main description is `docs/native-file-reexec-user-return.md`. GitHub
Actions results are separate from local execution, and queued jobs are not
counted as successful runs. Full Linux acceptance remains `HOLD`.
