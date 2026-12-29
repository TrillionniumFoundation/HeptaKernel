# Current103 syscall/fault control array repair

Both original cohorts passed their controls before their wrappers failed on
array-valued patch artifacts. This capsule preserves both FAIL reports,
complete child PASS directories, original durable-job stderr, and all new runs.

The five versioned source files add strict readers for patches.json and
program-header-changes.json. All ordinary reports retain the object-only
decoder. Duplicate keys and nonfinite values remain errors. The author pins
both complete original sources, checks the entire original comparison function,
and proves seven reversible replacements. The comparison body has one decoder
change. Original controls, object/image binding, and stack policy are unchanged.

The public source regression, two public builds, and two full saved-verification
entries passed. Each saved verification actually reexecutes the full original
static cohort, then compares complete canonical artifacts.

| Profile | Distinct refusals | Full successful cohort executions | Peak bytes | Required bytes | Reserved bytes |
|---|---:|---:|---:|---:|---:|
| syscall | 57 | 2 | 61200 | 187696 | 262144 |
| fault | 40 | 2 | 3984 | 16048 | 16384 |

There are 97 distinct refusals and 194 successful observations. The original
failed parents retain 97 child PASS refusals separately. Requirements remain
three times the actual peak plus 4096 bytes.

From the original repository, run:

    make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk test-disk-init-path-stat-root-current-stack-controls-v2-source

For a complete fresh-cohort replay:

    make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk verify-disk-init-path-stat-root-current-stack-controls-v2 PATH_STAT_ROOT_STACK_V2_SAVED_REPORT=/home/qq/heptakernel-b6dee9659703/path-stat-root-current103-stack-v2-r1/syscall/report.json

Use /home/qq/heptakernel-b6dee9659703/path-stat-root-current103-stack-v2-r1/fault/report.json for fault. Full build commands are documented in
docs/disk-init-path-stat-root-current-stack-controls-v2.md.

All 2716 regular file members (1886772912 uncompressed bytes) were compared
byte for byte after compression. Sorting members by basename and content hash
improves compression without omitting files or substituting references.
Reassemble the listed archive parts to recover the tar.xz file.

Exact frozen runtime101, 13 qualified profiles, and current103 image/transport
trees remain external requirements. Original gates bind absolute paths; this
capsule is not independently relocatable.

There were zero HIA compiler calls, native owner calls, guest executions or
altered-image executions. Runtime qualification, default adoption and full
rewrite completion remain false. Full Linux acceptance stays HOLD.
