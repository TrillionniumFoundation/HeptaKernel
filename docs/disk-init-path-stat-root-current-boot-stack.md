# Explicit current103 boot-stack control consumer

This entry connects the complete original boot-stack control cohort to an
explicit current103 image and its matching transport report. It preserves
tests/test_disk_init_boot_stack.py byte-for-byte, including five positive
controls, 37 assembled refusal fixtures and 11 complete-image or boundary
refusals. The original 65,536-byte reservation and three-times-bound plus
4,096-byte margin apply.

## Admission and execution

The entry first verifies the complete current image through its standalone
transport verifier, including the retained101 gate and every transport/stack
proof. It writes the genuine current103 physical/executable observer view and
passes that view to the unchanged original run_controls function. It does not
manufacture a legacy BUILT report or replace an original module's globals.

Each build captures source inputs, original prerequisite reports, tool
identities, the view and every generated control artifact. It rechecks the
complete image and transport after the cohort and requires every original
input to remain unchanged. The successful cohort records 42 assembler
invocations, five positive fixtures and 48 refusals. Altered images are never
executed; HIA compiler calls, native owner calls and guest executions are zero.
If a control run fails, its original partial files remain and an unknown
assembler invocation count is not presented as zero.

## Saved verification

Saved verification revalidates the complete current prerequisites and stored
source/tool/artifact receipts. It then runs the same original cohort in a fresh
temporary directory. Comparison includes every artifact and every binary byte.

The comparator normalizes only the control-output directory prefix and the
dependent receipt hashes of JSON files whose embedded paths consequently
differ. It checks each internal receipt against its original bytes before
normalization. External inputs, non-path JSON values, filenames and binary
contents remain part of the comparison. Extra files, symlinks, duplicate JSON
keys, changed bytes and stale receipts are rejected.

Replay performs another 42 assembler invocations and rechecks the same five
positive/48 refusal cases. It adds zero guest or HIA executions and does not
increase the original accepted-case inventory.

## Entry points

Use the real completed image and matching transport with a fresh directory:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_boot_stack.py \
      --image-report /absolute/path/link-report.json \
      --transport-report /absolute/path/transport-report.json \
      --output /absolute/path/fresh-boot-controls

Independently recheck the saved cohort:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_boot_stack.py \
      --verify-only /absolute/path/fresh-boot-controls/report.json

Make exposes test-disk-init-path-stat-root-current-boot-stack and
verify-disk-init-path-stat-root-current-boot-stack. The existing explicit
PATH_STAT_ROOT_CURRENT_IMAGE_REPORT and PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT
select the candidate. PATH_STAT_ROOT_BOOT_CONTROLS_OUTPUT and
PATH_STAT_ROOT_BOOT_CONTROLS_SAVED_REPORT select the control outputs.

The source suite currently has 11 admission and complete-comparison tests.
Its fixture blobs are not HIA or guest images. Actual full-image control
acceptance requires a completed cohort and saved replay; source tests alone
grant none. Fault, syscall and callback control cohorts remain separate, and
full Linux acceptance stays HOLD.
