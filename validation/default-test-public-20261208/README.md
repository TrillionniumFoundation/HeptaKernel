# Default test on the public integrated checkpoint

The actual default `make -j2 test` dependency graph passed on public commit
`5139a7148109a00b517df164896bf2b177840177`, tree
`f6b0d67fed1de628c6a66e60b3f2b910476a5453`. The execution completed with exit
code 0 on December 8, 2026, from 08:22:41 to 08:24:26 America/New_York.
The exact command, tool locations, elapsed time, source identity and log hash
are in `summary.json`. The worktree was clean before and after execution.

The Make log records 170 test-script commands involving 109 distinct
`tests/test_*.py` scripts; build helper invocations are separate. Repeated
normal and intentionally incorrect inputs are not independent whole-system
coverage. This run includes the corrected legacy OFD-generation fixture.

`complete-build.tar.xz` preserves all 2,966 files remaining in the actual
build directory, the complete Make log, and the execution receipt: 2,968
files totaling 279,949,212 uncompressed bytes. Every archived member was read
back and checked against `complete-build-files.json.gz`. The archive is
1,866,556 bytes with SHA-256
`416bfdc09c329b65df94451c218300f49020fb258220aca84b7efdc8f3ed0624`.
`build-report.json.gz`, `make-test.log.xz`, and the exact candidate source
inventory in `candidate.json.gz` are also available directly.

The archive does not supply a fresh compiler bootstrap. This run used the
previously qualified, hash-checked compiler artifacts and recorded QEMU
runtime. Existing development failures in other evidence directories remain
unchanged. The earlier local checkpoint under `default-test-20261208/` is
retained separately and has not been relabeled as this public checkpoint.

The new checked-subviews, unified-router, replacement adapter and actual-exec
guest targets are independent optional gates with their own retained receipts.
A default test pass does not say those optional targets ran in this command,
or that remote GitHub Actions completed. `full-acceptance` is a separate
whole-project requirement; full Linux acceptance remains **HOLD**.
