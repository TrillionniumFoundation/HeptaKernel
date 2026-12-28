# Anonymous bitmap component build entry — 2026-12-28

This batch adds the reproducible Make/CI entry for the existing eight real HIA
objects and verifies the source-only/native build boundary.

`complete-component-evidence.tar.gz` retains both fresh source and component
outputs, including every source snapshot, compile stdout/stderr, object,
prelink result, linked component and stack record. `manifest.json` identifies
all archived members by byte count and SHA-256. The archive is deterministic
and contains only relative regular-file names. The root review checked every
member and every current source identity.

Measured results: 147 frozen source inputs, 16 subject compiler invocations,
one prelink-gate compilation, two ordinary prelink calls, nine exported
symbols and zero unresolved imports. The missing-leaf control returns code 10.
The init stack requirement is 55,792 of 65,536 bytes and the syscall stack
requirement is 76,432 of 262,144 bytes under the existing policy.

The five build-entry boundary tests pass; their complete stdout/stderr and
root execution receipt are retained here. Kernel subject calls, privileged
executions and guest boots are all zero for this component batch. Full Linux
acceptance remains HOLD. This batch does not adopt a default runtime.

Reproduce through `tools/disk_init_anon_bitmap_component_v2.mk`; see
`docs/native-disk-init-anon-bitmap-component-v2.md` for compiler restore and
fresh-output requirements. The separate guest integration batch qualifies
physical execution.
