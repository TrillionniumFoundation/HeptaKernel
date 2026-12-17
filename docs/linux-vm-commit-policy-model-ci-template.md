# Inactive CI template for the Linux commit-policy source model

These templates are not active workflows. The parent integrator must review the complete source, obtain the independent source review, and install the unchanged contents at the active paths before any CI run. This package does not claim a Python syntax check, YAML parse, model run or successful CI result.

## Fixed operation

The runner starts exactly one child: the frozen 50,791-byte campaign `7ee499965b3cd57fc394a1210b7a4e6b98fad38d`, under Python 3.12 with `-I -S -B`. It supplies the checkout root and a fresh output directory. The child uses the unchanged `17640f77dd5ccaeb1a67042ca2006145cf1b286d` source model with its original parser, operations, two-million-step limit and call-depth limit of 32.

The campaign's numerical oracle and guarded bytearray observations have been reviewed as source. The actual number of cases, returns, pre-entry refusals and complete report remain unobserved until that child runs. The wrapper neither changes the campaign nor imports its code to replay the cases. It reads the completed child report and complete saved artifact bytes to verify attribution and retention. A separate saved-data reviewer is responsible for independent numerical replay after an actual run.

There is no author, compiler, linker, emitted-subject call, provider call, native library load, guest or runtime activation in this workflow.

## Exact source and execution boundary

The 14 frozen campaign dependencies and the original campaign are the child's 15 inputs. The CI layer also pins the independent review `bab5115d678c8d2c6b5d17d9890f8aaccfe3778b` and snapshots its own entry and workflow, producing an 18-file CI source inventory.

The active workflow permits only pushes to `codex/hia-shared-vm-8180` affecting 18 explicit source paths. It has no schedule, pull-request trigger, workflow-dispatch trigger or main-branch activation. The job checks the exact `HEAD == GITHUB_SHA` and an unchanged tracked worktree before and after the attempt. It reads the CI runner as bytes, verifies those bytes against the runner's exact HEAD Git blob, and executes the same bytes without a cached project module.

The Actions checkout, Python setup and artifact upload actions use the existing fixed commit IDs. Repository permissions are read-only and checkout credentials are not retained. The child timeout is 2,400 seconds; the job timeout is 45 minutes. Only real child progress is forwarded every five seconds. Each in-progress read uses the size observed on the same open stdout descriptor and reads that prefix, so later appends do not create a false length failure. Complete-file identity checks are retained after child termination. No planned count is printed as a completed invocation.

The proposed active paths are:

| Inactive template | Active path after root review |
| --- | --- |
| tools/check_linux_vm_commit_policy_source_ci.py.in | tools/check_linux_vm_commit_policy_source_ci.py |
| .github/workflows/linux-vm-commit-policy-source-model.yml.in | .github/workflows/linux-vm-commit-policy-source-model.yml |

## Complete original evidence

The fresh output is `build/linux-vm-commit-policy-source-model-ci/`. Its `run/` directory contains:

- `inputs/`: all 18 complete CI source snapshots.
- `model/`: the 20 original child files, including all 15 source snapshots, complete compressed case rows, the full attempt ledger, case inventory, per-row identity index and the unchanged original model report.
- `driver.stdout` and `driver.stderr`: complete original child streams.
- `invocation-start.json` and `invocation-result.json`: separate parent observations of the exact command, environment, start/exit state and elapsed time.
- `report.json`: the parent CI verification report, separate from the unchanged model report.

A successful archive therefore contains 43 regular files. The CI report's inventory excludes itself and contains 42 entries. Each original member is read in full, checked against its original identity, archived with its original mode, then extracted in memory and compared in full. The 42 pre-receipt artifact identities are built from the previously verified original model files, saved inputs, original streams and raw invocation records. The archive must equal those same identities plus the exact CI receipt, and the filesystem members are reread through the final log export. Fresh inventory sampling cannot silently replace this original identity baseline. No original report is reconstructed from a summary.

The complete archive, its original manifest, the original CI report and the original model report are exported through `HEPTAKERNEL_COMMIT_POLICY_MODEL_FILE_V1` and `HEPTAKERNEL_COMMIT_POLICY_MODEL_PART_V1` records. Each base64 part has at most 4,096 characters and carries its file name and exact index. The complete actual encoded size is checked before the first marker. A 24-MiB base64 ceiling keeps the exported job log bounded; exceeding it causes failure with the complete artifact retained, rather than truncation or a smaller rerun.

The whole artifact directory is uploaded even after a failure. File writes use exclusive creation, verify complete saved bytes, and protect cleanup against secondary exceptions. If the child fails, its partial trace, attempt ledger and failure snapshots remain intact. If final export fails after an archive was created, the archive may contain a pre-export observation receipt. Such a receipt is historical data: qualification requires the actual GitHub run to complete successfully and all final exported bytes to verify. Cleanup failure is recorded instead of claiming deletion succeeded.

## Scope that remains open

A finite ordinary source-model campaign does not qualify the compiler, real per-CPU counters, live MM authority, accounting updates, rollback effects, concurrency, native stack use or runtime integration. The HIA input counter word remains synthetic numeric data representing the documented upstream helper-result bits. The rollback output records a numerical obligation; it performs no accounting rollback. Full Linux acceptance remains HOLD.

Source checks, source-model observations, future original compilation and runtime qualification remain separate evidence stages. If the original source model rejects an operation or a numeric comparison fails, the CI attempt must preserve that failure. The templates contain no fallback interpreter, new operation, profile change or limit increase.
