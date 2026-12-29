# Current103 boot controls: argv JSON repair

The first recorded current103 boot-control run reached the complete original
cohort: five positive controls, 48 refusals and 42 assembler invocations. Its
wrapper then failed while reading a real `command.json` file. The shared
`read_json` routine admits JSON objects; assembler commands are arrays of five
strings. The same object-only assumption also affected canonical artifact
comparison. The failed v1 report and successful original child report remain
unchanged.

The v2 consumer derives from the complete pinned v1 source. Its finite
transformations are reversible and checked before admission. The report schema,
source manifest and explicit entry point identify this revision. No frozen
native101 source, current103 image, original boot-control source or stack
policy is changed.

## Distinct JSON contracts

Ordinary reports continue through the original object-only decoder. Only
nested `command.json` artifacts use the argv decoder, which requires exactly
five strings and retains the original duplicate-object-key and nonfinite-number
rejection hooks. The existing builder then checks the exact assembler,
`--64 -o` arguments and fixture-local output/input paths.

Canonical comparison selects that same argv decoder only for command
artifacts. Every other JSON document retains the object contract. The original
path normalization, checked receipt dependencies, complete binary bytes and
artifact inventories remain unchanged.

One focused source regression reproduces both v1 failures on command-array
files, checks that ordinary reports still reject arrays, and compares complete
artifacts across two output paths. It also rejects malformed command shapes.
These synthetic reader fixtures execute no compiler or guest.

## Public build and saved verification

Use a fully verified current103 image and its matching transport report:

    make -f tools/disk_init_path_stat_root_current_boot_stack_v2.mk \
      test-disk-init-path-stat-root-current-boot-stack-v2 \
      PATH_STAT_ROOT_CURRENT_IMAGE_REPORT=/absolute/current103/image/link-report.json \
      PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT=/absolute/current103/transport/report.json \
      PATH_STAT_ROOT_BOOT_V2_OUTPUT=/absolute/fresh-boot-v2

Saved verification reexecutes the unchanged full cohort and compares every
artifact, retaining the original five positives, 48 refusals, 42 assembler
invocations and the 65,536-byte reservation with the 3x + 4,096-byte margin:

    make -f tools/disk_init_path_stat_root_current_boot_stack_v2.mk \
      verify-disk-init-path-stat-root-current-boot-stack-v2 \
      PATH_STAT_ROOT_BOOT_V2_SAVED_REPORT=/absolute/fresh-boot-v2/report.json

The corresponding direct CLI is
`tests/test_disk_init_path_stat_root_current_boot_stack_v2.py`, with the original
explicit `--image-report`, `--transport-report`, `--output` and `--verify-only`
interfaces. The source target is
`test-disk-init-path-stat-root-current-boot-stack-v2-source`.

Source checks alone do not qualify the complete control cohort. Actual
acceptance requires a successful new build and saved replay. Even a complete
PASS executes zero HIA kernel owners, zero altered images and zero guests.
Runtime/default integration remains false; full Linux acceptance remains HOLD.
