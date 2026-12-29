# Ordinary exec capture: same-allocation workspace reuse

This batch records 13 actual calls to the previously qualified HIA capture caller and its ordinary HIA planning providers. The linked physical-copy boundary is the existing C transport double. All calls reuse the same nine live allocations: the raw frame, owner table, mutable workspace, and six source pages.

## Observed contract

| Sequence | Calls | Current return | Workspace publication |
| --- | ---: | --- | --- |
| Initial capture | 1 | 0 | READY published |
| Each of three descriptor lengths, minus and plus one | 6 | -22 / EINVAL | The old complete workspace remains unchanged |
| Four non-exec syscall numbers, including a nonzero upper half | 4 | -22 / EINVAL | The old complete workspace remains unchanged |
| First admitted transport refusal | 1 | -16 / EBUSY | Old READY cleared |
| Recovery on the same allocations | 1 | 0 | READY published again |

Consumers must require the **current return value to be zero** before consuming a READY workspace. The early-rejection contract preserves caller-owned output bytes; old READY alone is insufficient. The native HIA source and its existing ABI are unchanged.

The syscall-number controls are 58, 60, 0x13579bdf0000003a, and 0x4000003b. The six descriptor controls report a length one byte below or above each exact required length. The allocated buffers include their original complete guards throughout all calls.

## Retained observations

- 13 actual return values, descriptor lengths, allocation identities, and complete before/after allocations.
- 1,288,352 bytes of after-call root/page observations and 14,976 bytes of after-call guards; the corresponding before-call bytes are also retained.
- 19 actual controlled transport trace entries, each 256 bytes.
- All 234 dependency payloads are embedded, including source files, the original build and host reports, all loaded objects, and the complete loaded library.
- The loaded 157,787-byte text section was checked against its file before and after the campaign and remained identical.
- A separate saved reader passed both unmodified replays and rejected eight semantically altered records. Its three execution-guard probes emit synthetic audit events; they are not native target calls.

The new campaign performs zero HIA compilations, zero guest boots, and zero successful privileged physical copies. Runtime qualification and default adoption remain false. The consumer gate in this regression is checked by Python; this batch does not claim a new native exec consumer or a process transition.

## Portable saved replay

From a checkout containing this batch:

```sh
python3 -I -S -B tools/replay_disk_init_exec_capture_workspace_reuse_v1.py \
  --report validation/native-exec-capture-workspace-reuse-v1-20261228/native-report.json.gz \
  --output /tmp/heptakernel-capture-reuse-replay
```

Choose a fresh output directory. The driver pins the complete compressed report by size and SHA-256, restores the embedded repository sources into that directory, and starts the frozen reader in a separate Python process. The reader does not load the target library, execute native code, compile, launch subprocesses, or boot a guest. Its audit guard rejects native-loading, process-creation, and memory-mapping events. The driver itself starts one reader process.

The replay compares exact observation bytes with the original independent capture oracle, checks continuity between adjacent calls, verifies complete guards and immutable input pages, and checks the current-return consumer gate. Embedded non-source dependencies remain available in the pinned report without being loaded.

## Native rerun

The native test requires the retained build report and ordinary C-double host graph from the earlier capture qualification:

```sh
python3 -I -S -B tests/test_disk_init_exec_capture_workspace_reuse_v1.py \
  --build-report /absolute/path/production-exec-capture-build-r2/report.json \
  --host-report /absolute/path/production-exec-capture-host-r3/report.json \
  --output /absolute/path/new-capture-workspace-reuse
```

The native runner revalidates the original source closure, compiler qualification, complete object/link bindings, and exact controlled transport source before loading the already built ordinary library. It does not rebuild or load the privileged physical-copy graph.

## File identities

The complete native report is 1,921,745 bytes with SHA-256
`2e1129ff8c9120c3c337425847f58ff9b76fcf8e46dbffed47315025b6dc7f78`.
The machine-readable publication manifest supplies identities for all distributed observations and source files.
