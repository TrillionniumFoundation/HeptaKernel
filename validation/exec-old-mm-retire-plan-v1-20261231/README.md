# Complete old-MM retirement candidate evidence

This directory publishes the complete source/data and original-compiler evidence for `native_disk_init_exec_old_mm_retire_plan_v1`. See [the design and result description](../../docs/disk-init-exec-old-mm-retire-plan-v1.md).

The archive identity and ordered chunks are in `parts.json`; `manifest.json` lists every member with its exact byte length, SHA-256 and file mode. `summary.json` reports the 24 completed owned-byte cases and two actual original-compiler invocations. Compiler output was read statically; generated code was not executed.

Restore all published parts into a new output directory:

```sh
python3 -I -S -B validation/exec-old-mm-retire-plan-v1-20261231/restore-parts.py --directory validation/exec-old-mm-retire-plan-v1-20261231 --output /tmp/heptakernel-retire-evidence
```

The wrapper checks the unchanged original restorer, each chunk, and the complete archive before restoration. The original restorer validates every file and its mode. The separate strict-archive readback checks a single XZ stream and a zero-only tar terminator.

The retained first packaging attempt failed the wrapper's original-restorer hash before reading any chunks. Its extra trailing LF was removed only after both byte identities were verified. The failure history is in the restored `history/packaging-attempt-01/`; `transport-correction.json` exposes the correction directly. Source authoring, compilation and data checks were not repeated.

All commands, outputs, fixtures, source snapshots, and prior failure records in the archive are evidence. Restoring the archive does not execute them. The runtime defaults, qualification pins and original implementation remain unchanged.
