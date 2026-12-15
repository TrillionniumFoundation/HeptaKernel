# Runtime98 aggregate failure at source 4ae54ef

## Observed outcome

The original GitHub Actions run [49393941323](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323), job [152113473475](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323/job/152113473475), completed with failure at source `4ae54efdf34ccb95401f1f1810d31331fe3efb00`. This evidence retains the complete decoded API job log, its identity, original API metadata, all 289 one-line JSON records, and a source-bound diagnosis. No workflow was rerun or cancelled, and no repository program was executed while preparing this evidence.

Steps 1–29 succeeded. Step 30 failed; positional-provider qualification and the final coordinated receipt were skipped. Artifact upload succeeded. The job took 9,043 seconds (2 h 30 min 43 s), including artifact upload; the aggregate step took 7,672 seconds (2 h 7 min 52 s). This was an assertion failure, not the 360-minute job timeout.

## First actual failure

At 2026-12-15 01:45:16 UTC, `tests/test_disk_init_stop_paths.py:285` required the `stop_report` call-binding target to be `native_disk_init_stop_report` and raised `AssertionError`. Make reported `test-disk-init-stop-paths` exit 1. An already active parallel CR3-refusal target finished at 01:50:07, then make returned exit 2.

The assertion precedes output-directory creation, fresh user-program generation, and the QEMU loop. This invocation of the stop-paths campaign therefore started zero guest executions. This does not mean the whole job ran zero guests: earlier, separately reported normal and other retained campaigns did execute.

## Exact source contract mismatch

At the same source commit, `arch/x86_64/disk_init_boot.S` calls `native_disk_init_stop_start` at the historical `stop_report_call_site`. `tools/build_disk_init_runtime.py` maps `CALLS['stop_report']` to the `stop_start` export and verifies the direct CALL bytes in both linked and boot ELF images. Its `stop_start_binding` retains two separate identities: the coordinator export `native_disk_init_stop_start`, and its original terminal provider `native_disk_init_stop_report`.

The stale test requires the old direct terminal symbol at the coordinator call site. The original terminal remains separately bound; its disappearance is not the cause. The original traceback does not print the actual field value. The current target identified here is derived from the pinned source and strict producer contract; no unretained runtime-report contents are invented.

`source-bindings.json` hashes eight directly relevant source files and recomputes each Git blob identity. This is a limited source diagnosis, not a claim that every runtime source or artifact member was downloaded.

## Preserved partial observations

The raw log includes the callback-finish host result (1,248 coordinator entries), its 53 static binding controls, NONBLOCK host (36,486 owner entries), and the real bounded NONBLOCK campaign (four boots / 148 syscalls). It also records 88 syscall-stack controls, 59 fault-stack controls, and 48 boot-stack controls, all with their original scope and capacities. The two ordinary disk-runtime campaigns each report 12 boots / 308 syscalls; the process campaign reports six boots / 150 syscall entries / 144 returns. These individual records remain separate. Repeated summaries are not added together as new executions.

The configured aggregate contains 97 unique make targets, with cache qualification serial before the parallel `-j2` invocation. `configured-targets.json` preserves that requested inventory; it does not claim all 97 completed. Dependency scheduling means the source list alone cannot establish every target's execution order. The 90 printed JSON objects with `status=PASS` are individual component or subcampaign records, not 90 completed aggregate targets.

The complete runtime98 acceptance remains incomplete. No final coordinated CI receipt was emitted, the positional-provider step was skipped, and default-kernel promotion and full Linux acceptance remain unqualified/HOLD. Prior default87 passes and independent IST1 passes do not complete this failed run.

## Retained artifacts and readback boundary

The final artifact is [16834766119](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323/artifacts/16834766119), 1,778,159,362 bytes, SHA-256 `373ac8142b4a4ac8d372db8d4eba0376bbd7929e78c2df67a856de1686261172`. The API size/digest/identity agree with the original upload log. The separate qualified-emulator artifact remains listed in `artifacts.json`.

The 1.78 GB ZIP was not independently downloaded or unpacked for this evidence. Its member hashes and runtime-report contents are therefore not claimed as independently verified. The complete 312,300-byte API job log is retained unchanged with SHA-256 `2843ce7689ca49acfc075a8aaa71ab0713cbc7db63a4013e8a32d30a265e0cde`.

All files in this evidence directory are JSON, Markdown, or original text logs. No production source, test, workflow, compiler lock, or Git ref is changed by this evidence commit.
