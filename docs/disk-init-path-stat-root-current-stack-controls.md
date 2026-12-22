# Current103 syscall and fault stack controls

These explicit consumers apply the original stack mutation cohorts to a verified 103-object path-stat-root image. Each complete cohort verifies the current image and matching transport before the positive proof and again after all controls. An original101 or current102 report cannot substitute for those prerequisites.

## Preserved controls and changed entry interfaces

The author at tools/author_disk_init_path_stat_root_current_controls.py pins the complete original syscall and fault control sources. Its finite replacements introduce the explicit current image/transport gate, current syscall checker, source inventory, separate schemas and CLI parameters. It reverses every replacement and compares every original byte. Original raw-byte mutations, expected refusal reasons, control inventory, margin assertions and complete readbacks remain in the derived cohorts. Original helper bodies are also compared verbatim in source tests.

| Profile | Original refusal controls | Fixed stack capacity | Required margin |
| --- | ---: | ---: | --- |
| syscall | 57, including nine callback observer controls | 262,144 bytes | 3 × actual maximum + 4,096 bytes |
| fault | 40, including HIA fault publication controls | 16,384 bytes | 3 × actual maximum + 4,096 bytes |

Syscall selects the current native dispatcher, HIA callback observer and HIA terminal exit. Fault selects the original HIA publication path. Alternate legacy profiles are not selected by these entries. The original full mutation bodies still include their mismatched-kind refusal controls.

The syscall cohort uses the current checker's repaired private policy namespace. Its unchanged four policy controls therefore modify the policy path actually read by the current checker. The original checker, control modules and source files are preserved.

The author creates tests/disk_init_path_stat_root_current_syscall_stack_controls.py and tests/disk_init_path_stat_root_current_fault_stack_controls.py. These have direct explicit-input CLIs and can produce their own complete reports. The shared entry below adds source snapshots, artifact inventories and saved replay.

## Execute and verify saved observations

Supply an actual current103 image report and its matching transport report:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls.py \
      --profile syscall \
      --image-report /absolute/current103/link-report.json \
      --transport-report /absolute/current103/transport-report.json \
      --output /absolute/new-syscall-controls

Use a separate fresh directory with profile fault for the fault cohort. Saved verification is:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_stack_controls.py \
      --verify-only /absolute/new-syscall-controls/report.json

The wrapper's report schema is heptakernel.path-stat-root-current-stack-controls.v1. Saved mode reexecutes the entire derived cohort in a disposable directory, including the complete current prerequisites. It compares the complete artifact inventory, every binary byte and every JSON value. Only the output-directory prefix and dependent, already byte-checked internal JSON receipts are normalized. External source/tool/image identities remain unchanged. Extra artifacts, changed bytes, stale receipts, duplicate JSON keys and symlinks are not discarded.

The comparison uses the complete previously reviewed boot-control comparison code object in a private namespace whose artifact inventory requires proof.json and artifacts.json. It does not modify the boot comparator's globals. All saved original files remain unchanged.

The Make targets are:

- test-disk-init-path-stat-root-current-stack-controls-source
- test-disk-init-path-stat-root-current-syscall-stack
- test-disk-init-path-stat-root-current-fault-stack
- verify-disk-init-path-stat-root-current-stack-controls

Execution requires PATH_STAT_ROOT_CURRENT_IMAGE_REPORT, PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT and PATH_STAT_ROOT_STACK_CONTROLS_OUTPUT. Saved replay requires PATH_STAT_ROOT_STACK_CONTROLS_SAVED_REPORT. No prerequisite image is built or selected implicitly.

## Source validation and scope

The initial source validation passed 19 tests. They check complete derivations and unchanged helper bodies, current preflight ordering, refusal before positive proofs, the repaired policy binding, snapshot inventories, complete artifact comparison, failed-report rejection and unsupported promotion. Synthetic artifact specimens and mocked failing prerequisites are explicitly source-test fixtures.

That validation ran zero complete syscall/fault image-control cohorts, zero HIA compilers, zero native kernel calls and zero guests. The 57/40 counts above specify required complete workloads, not source-test runtime credits. Actual image cohorts remain unqualified until their separate execution and saved replay succeed.

Even a passing full control run executes no altered image. It provides static refusal evidence for the supplied image and does not qualify ordinary user return, interrupts/NMIs, nested fault recovery, SMP or the full Linux rewrite. Runtime/default integration remains false and full Linux acceptance remains HOLD. Absolute prerequisite/source identities and their complete native ancestry must remain available for saved verification.
