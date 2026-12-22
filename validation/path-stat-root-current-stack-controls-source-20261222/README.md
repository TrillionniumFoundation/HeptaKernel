# Explicit current103 syscall and fault control source validation

The 19 source, admission and artifact-comparison tests passed. Complete original syscall/fault source inverses and unchanged control helper bodies were checked; mocked failing prerequisites stopped before either positive proof. Tests also exercised every saved-artifact byte/value boundary, stale receipts, additional artifacts, duplicate JSON keys, symlinks, failed reports and unsupported runtime promotion. Synthetic fixtures are not native evidence.

The original report and stdout/stderr are preserved here. The complete integrated Make dry runs, required-input refusal and workflow YAML/bash checks are recorded separately in entrypoints.json. None of these checks ran a complete actual syscall/fault cohort, an HIA compiler, a kernel-native function or a guest.

The required actual cohorts contain 57 syscall and 40 fault refusal controls. They still await a fully verified current103 image/transport pair and separate execution plus saved replay. The consumer verifies the full prerequisites inside each cohort before and after the unchanged controls; saved replay reexecutes the full cohort and compares its complete artifacts. The frozen r5 current102 source tree was not edited by this batch.

Source validation used the independent working tree based on 3db82b4 plus the published current103 additions and policy correction. The concurrent main bootstrap and ext2 changes are outside this local runtime scope. This is not a whole-main runtime qualification. Full Linux acceptance remains HOLD.
