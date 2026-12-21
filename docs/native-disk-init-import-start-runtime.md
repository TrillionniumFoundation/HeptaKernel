# Separate import-start runtime image

`tools/build_disk_init_import_start_runtime.py` builds a separate image from an
authenticated completed runtime101 and its exact 102-object native successor.
All 101 original object paths and bytes remain unchanged; original provider
indices 96 and 25 are shared. One new caller replaces two assembly calls,
leaving 24 assembly CALL sites and a 992-byte ordinary-ABI metadata tail.

The builder freezes source bytes before assembly, reproduces the qualified
bootstrap object with the same assembler, binds both complete ELF images and
recomputes every original transport and stack check. The original stack
capacities and three-times-maximum plus 4,096-byte reserve remain mandatory.
Its source closure joins authenticated producer maps and deterministic imports;
later observers cannot expand an earlier frozen map. Every artifact is reread.

Build with `--predecessor-runtime-report`, `--native-report`,
`--bootstrap-report` and a fresh `--output`; replay with `--verify-only`.
Keep the locked external tools and reports at their recorded paths, and use
a task-private `TMPDIR`. File readback requires `BUILT`, the complete artifact
manifest and the final source/tool reread flag. The default remains unchanged.

`tests/test_disk_init_import_start_runtime.py` retains the original twelve
ordered PC/Q35 cases. Supply `--runtime-report`, `--qemu`, `--qemu-binary` and
`--output`; `--readonly-media` starts a separate read-only campaign. The added
observer checks the complete canonical and copied 107-byte requests and all
padding beyond the 619-byte control view. The copy has a read-only logical
borrow; its storage remains hardware writable. Original runtime checks remain.

Saved readback uses `--verify-only` and a separate output directory. It
reconstructs every observation, checks all inputs and artifacts, and recomputes
every aggregate count. It executes no additional guest or native subject.
Builds and static checks alone do not qualify guest execution. Complete Linux
acceptance remains `HOLD`.
