# Exact process-accounting source adoption, 2026-12-20

This integration preserves two independently qualified HIA compositions and
their complete evidence. The `getrusage` source was qualified at
`c70f75c6e3fdbd4ab734086ff89b016d9cefc088` (223 native calls) and its complete
evidence was promoted to main at `ee847c1e428ba94abddb59dc86bd838f1b7336e5`.
The `wait4` source was qualified at `6f86ea0d0634414f148a0f3b921b337b2a48580e`
(1,958 native calls); its complete evidence was published at
`4f314e13c6894d4050ff13601bc6f80ec5db5efa`.

The source union contains exactly 206 files: 194 wait4 inputs, 88 getrusage
inputs and 76 shared files. Every byte, SHA-256, Git blob and executable mode
agrees with the respective frozen campaign. Each original complete campaign
was rebuilt using prepare-only mode in the combined checkout and matched its
original `campaign.json` byte for byte. This comparison executed no native
subjects. The unchanged accounting main integration gate passed against all
97 inputs with the full local commit identity.

Root independently checked the complete wait4 archive: 3,794 files, 169
directories, six original native graphs, 7,832 journal records and 5,626
retained allocations. A pure Python replay from the archive's frozen source
reproduced all 1,958 cases and original guarded-record conclusions. Its earlier
18-call interrupted prefix remains a separate incomplete campaign. The
getrusage complete archive independently passed its 350-file, 223-entry check.
The existing 674-entry accounting archive and its original providers remain
unchanged. These separate execution counts do not establish a combined kernel
or default syscall campaign.

The first local accounting source check failed because 22 exact historical
evidence files were outside the new sparse checkout. Its original stderr is
retained here. Those files were restored from the existing HEAD with their exact
Git blobs, SHA-256 and modes. The unchanged original gate then passed; no source,
test, count or policy was edited to obtain that result.

Run from the repository root of a complete checkout:

```sh
python3 -I -S -B validation/task-process-accounting-main-integration-20261220/verify_source_imports.py
python3 -I -S -B validation/native-task-getrusage-values-step-20261220/verify_archive.py
python3 -I -S -B validation/native-task-wait4-rusage-step-20261220/verify_archive.py
```

These readback commands do not execute a compiler, native subject or guest.
The current native fixtures use supplied coherent accounting values. Actual
scheduler sampling, concurrent task ownership, user copyout, wait blocking and
wakeup, default dispatch and full Linux integration remain separate work. Full
Linux acceptance remains `HOLD`; no whole-system or complete syscall gate is
accepted by this adoption.
