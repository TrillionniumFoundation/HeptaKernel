# Current102 metadata fixture collision and source checks

The c850087e0499eac2728ee85d16b82c882310b23d offline contract workflow completed with a real failure in the metadata source tests. Run 51019301315, job 157514950512 passed the PIO fixture's 19 tests and its CLI check, then ran 21 metadata boundary tests and reported one UnboundLocalError at ancestor_fixture's copy.deepcopy(rows). The original fixture also bound the name copy inside its relocation comprehension.

The proposed source change renames only that comprehension's local variable from copy to occurrence in its two uses. It preserves the relocation values and the existing copy module reference. It changes only tests/test_disk_init_getcwd_owned_current_stat_runtime_support.py. The actual runtime consumer, HIA source, locks, image/transport verifiers and running frozen source tree are unchanged.

## Actual checks and limits

An independent ai395 checkout copy used source commit 6ffd63cc13385fa92c747b0a668727c687c38755. The target source bytes are identical to c850's Git blob 23ed1d190e8e276a18d05f0f81c943864c990950. Python 3.14.4 [GCC 15.2.0] ran the unmodified fixture's complete 21 tests successfully, then ran the changed fixture's complete 21 tests successfully. The local original run did not reproduce the CI error. These observations do not establish an interpreter-version cause. The actual failed CI run remains FAIL; a subsequent CI run must confirm the patched source gate.

The source tests assemble ordinary stimulus ELFs and exercise synthetic records and refusal controls. This batch performs zero HIA compiler invocations and zero kernel guest executions. The active r6 cold graph is a separate campaign and receives no qualification credit from these tests.

## Contents

The archive includes the complete downloaded CI job log, returned GitHub run/jobs/source-file responses, the before/after test source, exact local test argv and stdout/stderr/status, returned durable process status/streams, the local source-test script, the 3,683-file copied-source identity inventory, and the report. Source files outside that inventory remain retrievable at the stated repository commit. The archive does not duplicate the entire repository or QEMU/toolchain runtimes.

manifest.json lists every payload member with byte count, SHA256 and mode. Archive readback verifies every member, complete inventory, and the unchanged original payload. readback.json reports that archival check; it is separate from the original CI/local test outcomes. No historical report was rewritten.

CI URL: https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51019301315
