# Current103 syscall/fault control artifact arrays, v2

The original current103 syscall and fault wrappers run their original cohorts
successfully, then fail while canonicalizing saved artifacts. The shared
comparison calls the object-only report decoder on every JSON file. The real
cohorts also write `patches.json` arrays; one syscall control writes a
`program-header-changes.json` array. These are static artifact records.
Both original FAIL reports and their completed child PASS reports remain
unchanged.

This version adds a separate consumer and public Make entry. It derives the
complete original wrapper with seven reversible replacements and copies the
complete pinned canonical comparison function with one decoder change.
The author checks both full original source hashes, the exact comparison
function, and a complete inverse back to the original wrapper.

Only nested `patches.json` and `program-header-changes.json` are decoded as
arrays. Patch records require an integer address and equal-length lower-case
hex byte strings; program-header records require the existing image label,
integer file offset, and 32-bit flag values. Empty patch arrays are valid.
Every other JSON artifact still uses the original object-only report reader.
Duplicate keys and nonfinite values remain errors. Canonical comparison
retains every binary byte, JSON value, and checked internal receipt.

The original derived control modules and all gates remain unchanged:
the syscall profile has 57 refusals and a 262,144-byte reservation; the fault
profile has 40 refusals and a 16,384-byte reservation. Both retain the
`3 * maximum_stack_bytes + 4096` requirement. Complete current103 image and
transport verification, source derivation, object/image readback, and complete
fresh-cohort replay remain mandatory. The replay creates fresh static
artifacts and compares their complete canonical inventory.

## Public entry

Run the focused source regression:

```sh
make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk \
  test-disk-init-path-stat-root-current-stack-controls-v2-source
```

Run either original control profile against explicit completed prerequisites:

```sh
make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk \
  test-disk-init-path-stat-root-current-stack-controls-v2 \
  PATH_STAT_ROOT_STACK_V2_PROFILE=syscall \
  PATH_STAT_ROOT_CURRENT_IMAGE_REPORT=/absolute/current103/image/link-report.json \
  PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT=/absolute/current103/transport/report.json \
  PATH_STAT_ROOT_STACK_V2_OUTPUT=/absolute/fresh/syscall-controls
```

Use `fault` for the fault cohort. Replay a completed report:

```sh
make -f tools/disk_init_path_stat_root_current_stack_controls_v2.mk \
  verify-disk-init-path-stat-root-current-stack-controls-v2 \
  PATH_STAT_ROOT_STACK_V2_SAVED_REPORT=/absolute/completed-controls/report.json
```

The CLI also accepts the unchanged explicit build arguments or
`--verify-only /absolute/completed-controls/report.json`.

These commands execute source/byte analysis and the original static controls.
They make zero HIA compiler calls, native owner calls, guest executions, or
altered-image executions. Runtime qualification and default integration stay
false; full Linux acceptance stays HOLD. The revision does not change the
frozen current101/current102 graph or the completed current103 image.
