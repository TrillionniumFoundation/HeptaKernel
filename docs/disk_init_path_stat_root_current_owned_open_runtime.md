# Current103 owned-open consumer

This is an explicit consumer of the verified 103-object path-stat-root successor image. It runs the unchanged original owned-open disk workload on that image and replays its saved observations. It does not construct or select an image, enable a different open model, or transfer qualification from a previous guest run.

The entry point is `tests/test_disk_init_path_stat_root_current_owned_open_runtime.py`; implementation and source boundaries are in the corresponding `disk_init_path_stat_root_current_owned_open_runtime_support.py` and `test_disk_init_path_stat_root_current_owned_open_runtime_support.py`.

## Prerequisites and actual native bindings

Both reports are mandatory: a `heptakernel.disk-init-path-stat-root-current-linked-image.v1` image with status `LINKED`, and its matching current103 transport proof. The existing full image and transport verifiers run before execution and again after the four cases. A wrong schema, missing original101 ancestry, changed source, mismatched receipt, changed executable, or failed transport proof stops execution. A structural observer view cannot replace these gates.

The retained101 inventory and both appended objects are verified. The consumer additionally rereads the actual ABI metadata and complete relocated text of the open graph in both the ELF64 link and ELF32 boot image. It checks the retained caller at slot 75 and the active caller at slot 102, together with these retained providers:

| Slot | Export | Parameters | Result | Effects | Direct provider dependencies |
| --- | --- | --- | --- | --- | --- |
| 3 | `vfs_open_syscalls` | `[6,7,7]` | 3 | 14 | None |
| 13 | `native_vfs_legacy_open` | `[7,7,7]` | 3 | 14 | One call to slot 3 |
| 23 | `native_vfs_open_packet` | `[6,6,7]` | 3 | 14 | None |

Each caller imports all three once with caller contract 4, six register words and the same signatures and effects; providers use contract 1. ABI symbol indices are not assumed to be identical between the two callers. Actual rel32 targets and complete loaded text are compared.

The retained ordinary route is also bound: active caller 102 → VM 63 → ordinary frame 26 → dispatcher 22 → providers 3/13, with packet calls from frame 26 to 23. Thirteen specified call-edge groups are checked. Full relocation lists remain covered by complete-text reconstruction, including calls unrelated to open. The new ordinary root-stat object at slot 101 is not credited with handling these open requests: its selector is for stat/lstat, while these workloads retain the original VM fallback for legacy open.

The selected open source identity must match the frozen source manifest of the current image. The original runner, program, complete memory oracle, model selector and normalized-model dependency files have fixed source digests. Selecting the normalized-open profile is refused.

## Unchanged workload and observation seam

The consumer aliases the original `test_disk_init_owned_open_runtime.run_case` and `observe` functions and the original open profile's `user_program`, `plan` and `expected` functions. Their module globals are preserved. The original `memory_oracle` seam drives both frame prediction and full observation.

Two artifact readers reuse the published current103 reader code objects in private copied namespaces. Only the expected-memory predictor or program-plan function and the oracle binding differ. The published reader globals are not rewritten. This preserves the same launch, complete dump inventory, QMP request/response, assembly command and binary-input checks for the original open cohort.

| Case | Machine | RAM | ext2 block | Extra module | Calls | Open/openat calls | Owned path opens |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pc-a | PC | 64 MiB | 1024 B | None | 29 | 7 | 5 |
| pc-b | PC | 32 MiB | 4096 B | 1024 B | 27 | 20 | 20 |
| q35-a | Q35 | 64 MiB | 1024 B | None | 29 | 7 | 5 |
| q35-b | Q35 | 32 MiB | 4096 B | 1024 B | 27 | 20 | 20 |

A passing complete run has four actual guest executions, 112 syscalls and returns, 54 open/openat calls, 50 owned path opens, 26 successful owned opens and 24 owned open refusals. Four other open calls exercise retained legacy or outside-envelope handling. Eight owned reads and six owned writes account for 558 copied bytes in this fixed workload. These are required workload counts, not source-test guest credits.

Coverage includes full-width syscall and pathname values; private request and original register restoration; short, page-crossing and noncontiguous pathname capture; inaccessible pages; descriptor capacity before pathname access; flags and directory handling; descriptor reuse; open/truncate/append interactions with subsequent read, write and seek; final descriptor closure; and refusal without canonical state corruption.

The original observer compares every return register record and intermediate user snapshot, complete initial and independently predicted anonymous pages, final canonical VFS state, VM publication and allocator state. It also checks immutable runtime bytes and unchanged backing disks. The current103 adapter separately compares all 40,960 bytes of the active context beyond the original observer's 81,920-byte prefix. It does not claim that complete kernel state was observed at every individual syscall.

## Execute and replay

Use the explicit current103 image and matching transport reports from their original verified source tree, together with the pinned QEMU wrapper and binary. For example:

```sh
python3 -I -S -B tests/test_disk_init_path_stat_root_current_owned_open_runtime.py \
  --image-report /absolute/current103/link-report.json \
  --transport-report /absolute/current103/transport-report.json \
  --qemu /absolute/qualified-qemu/runtime/run-qemu \
  --qemu-binary /absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-owned-open-run

python3 -I -S -B tests/test_disk_init_path_stat_root_current_owned_open_runtime.py \
  --verify-only /absolute/new-owned-open-run/report.json
```

The output directory must be fresh. There is no smoke or alternate-profile option. QEMU binary SHA, wrapper, runtime payload manifest, source closure, compiler/image ancestry and all tools remain subject to the existing checks. Cases use the unchanged 300-second original runner timeout and read-only external QMP observation.

The independent Make fragment is `tools/disk_init_path_stat_root_current_owned_open.mk`. Its targets are:

- `test-disk-init-path-stat-root-current-owned-open-source`
- `test-disk-init-path-stat-root-current-owned-open-runtime`
- `verify-disk-init-path-stat-root-current-owned-open-runtime`

Runtime variables start with `PATH_STAT_ROOT_CURRENT_OWNED_OPEN_` and end in `IMAGE_REPORT`, `TRANSPORT_REPORT`, `QEMU`, `QEMU_BINARY` and `OUTPUT`. Replay requires `SAVED_REPORT`. The fragment refuses missing arguments instead of choosing or building a prerequisite.

The run schema is `heptakernel.disk-init-path-stat-root-current-owned-open-runtime-qualification.v1`. Saved verification rechecks the complete prerequisites, original open provider graph, source snapshots, tool identities, manifest, launch, QMP journal and raw memory receipts. It then invokes the unchanged complete observer into disposable output directories and compares all three regenerated files: `expected-calls.json`, `expected-memory.json` and `expected-open-calls.json`. No guest is launched and no compiler is invoked by saved verification. The saved evidence directory remains unchanged.

Saved reports retain absolute prerequisite and source identities; their complete external native/report closure must remain accessible. Copying a report alone is insufficient for qualification. Source and artifact manifests do not permit changing paths or silently substituting another checkout.

## Source tests and claim limits

The source suite assembles and links two real disk-input ELF programs, executes the complete Python memory model, and checks encoded plans and path bytes. Its refusal tests alter provider records, graph slots, call targets, source snapshots, dump journals, assembly argv and the third open replay file. Synthetic ABI/ELF-link specimens are explicitly mocked and are never counted as native compilations or guest executions.

Passing source tests contributes zero kernel native executions and zero guest executions. A successful runtime report qualifies only this bounded original owned-open cohort on the supplied 103-object image. It keeps `runtime_qualified`, `default_runtime_integrated`, `normalized_open_qualified`, `ordinary_root_open_route_qualified` and general Linux acceptance false/HOLD. Root-stat, getcwd, scheduler, SMP, supervisor fault recovery, general usercopy and full Linux compatibility receive no new qualification from this cohort.

Failures before a case preserve `case_attempts=0` and `guest_executions=0`. If the unchanged runner fails after a case starts but does not finish enough reporting to establish whether QEMU ran, the total is explicitly unknown rather than reported as zero; completed guest cases remain separately counted and all existing raw failure artifacts are retained.
