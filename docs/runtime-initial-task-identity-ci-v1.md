# Reproducing the boot-owned initial-task identity109 profile

The independent workflow `.github/workflows/disk-init-initial-task-identity-runtime-v1.yml` reconstructs the qualified initial-task identity graph on top of the published runtime105 and the retained getrusage runtime108 graph. It keeps the default runtime at 105 and the full Linux acceptance state at `HOLD`.

The production scope and the completed 28-guest campaign are recorded in [runtime-initial-task-identity-v1.md](runtime-initial-task-identity-v1.md). This entrypoint adds reproducible source staging, a strict execution-clock CLI, and an explicit Make campaign. It does not change the 25 frozen runtime and guest-consumer sources.

## Exact source composition

The canonical source directory remains `/__w/HeptaKernel/HeptaKernel`. The candidate checkout is preserved outside that directory before restoring the original source commit and published build. The three stagers then install only their declared paths.

| Stage | Added qualified source paths | Running total |
| --- | ---: | ---: |
| Original runtime105 inputs | 617 | 617 |
| Qualified runtime108 overlay | 82 | 699 |
| Qualified runtime108 consumer dependencies | 17 | 716 |
| Identity109 build and consumer dependencies | 34 | 750 |

The 34 identity additions are the exact difference between the complete qualified source inventory and the retained 716 paths. They are derived from the fixed published proof in `validation/runtime109-initial-task-identity-static-20270101/ci-source-closure.json`, whose SHA-256 is `041b90ff7c81dbd9c084ed25a1b78512751c43764fcded25fc9f7c1f57f02bb0`.

The complete stage inventory has 750 source paths. The formal 109 build still binds 710 inputs; the new-guest capture binds 644; the retained-guest capture binds 665; and the union of those two guest consumers has 667. These are distinct input sets and retain their original checks.

The old runtime108 Make file is protected separately. The identity stager preserves all 717 retained paths and installs 34 qualified sources plus three separately declared entrypoints:

- `tools/disk_init_initial_task_identity_v1.mk`
- `tools/freeze_disk_init_initial_task_identity_execution_v1.py`
- `tools/verify_disk_init_initial_task_identity_retained_v1.py`

The isolated qualification therefore ends with 754 regular files: 750 source inputs, the retained Make file, and the three identity entrypoints. The stager, its manifest, and the workflow remain available from the preserved candidate checkout.

### Frozen file modes

Git records the ordinary source files as non-executable regular files. The frozen identity additions require 22 files with mode `0600` and 12 with mode `0644`; the three new entrypoints require `0644`. The stager checks candidate contents against the pinned byte counts and hashes, then restores each installed and saved file to its exact declared mode.

The qualification used a candidate with normal Git checkout modes and checked every installed identity source against its frozen mode. It did not reinterpret the checkout's `0644` as the original execution mode.

### Failure and readback behavior

The stager validates the complete declared sets, the fixed source proof, protected paths, candidate contents, and expected preimages before installing the additions. Each file installation is atomic. The 37-file installation is a sequence of those operations; it is not one atomic transaction. The staging journal, saved preimages, and failure receipt describe any partial failure.

`--verify-only` rechecks the complete predecessor chain, protected files, installed files, saved inputs, and preimages with their byte counts, modes, and hashes. It performs no HIA compilation or guest execution.

## Staging entrypoint

After the original published build has been restored and the 82-path and 17-path stages have succeeded, invoke the new stage from the preserved candidate checkout:

```sh
python3 -I -S -B "$candidate/tools/stage_disk_init_initial_task_identity_sources_v1.py" \
  --candidate "$candidate" \
  --consumer-report "$stage/consumer-overlay/report.json" \
  --output "$stage/identity-source-overlay"
```

Here `$candidate` and `$stage` are absolute paths outside the canonical source root. The output directory must be fresh. The prior consumer report must identify the actual completed 17-path stage.

The corresponding saved check is:

```sh
python3 -I -S -B "$candidate/tools/stage_disk_init_initial_task_identity_sources_v1.py" \
  --verify-only "$stage/identity-source-overlay/report.json"
```

## Strict execution-clock CLI

The new CLI calls the existing complete `freeze_execution_bindings` implementation and immediately reads the resulting clock back with the live-domain check enabled:

```sh
python3 -I -S -B tools/freeze_disk_init_initial_task_identity_execution_v1.py \
  --build-report "$output/runtime109/report.json" \
  --output "$output/execution-clock.json"
```

The build report is the actual completed 109 graph. The output file must be fresh, canonical, outside the source tree and the build-report directory, and have an existing parent directory.

The binding reads the actual 109 and retained 108 graph, source-report identities, and linked images before recording the local monotonic epoch. The record identifies the boot, time namespace, and namespace offsets. It retains historical timestamps as provenance and never compares them across clock domains. It does not rewrite the original reports. Saved clock data is read without sampling a replacement epoch.

The CLI prints `BOUND` only after the newly written record has passed the live readback against both complete provider views. Its output explicitly records zero guest executions.

## Complete Make campaign

Run from the canonical source root after restoring the published toolchains and staging the source union:

```sh
make -j1 -f tools/disk_init_initial_task_identity_v1.mk \
  qualify-disk-init-initial-task-identity-v1 \
  INITIAL_TASK_IDENTITY_CORE_COMPILER="$toolchains/profiles/core/native-compiler-rebuilt-2" \
  INITIAL_TASK_IDENTITY_DISJOINT_COMPILER_DIR="$toolchains/profiles/disjoint" \
  INITIAL_TASK_IDENTITY_USER_VIEWS_COMPILER_DIR="$toolchains/profiles/user-views" \
  INITIAL_TASK_IDENTITY_BASELINE_REPORT="$original/entry/runtime105/report.json" \
  INITIAL_TASK_IDENTITY_QEMU="$original/qemu/runtime/run-qemu" \
  INITIAL_TASK_IDENTITY_QEMU_BINARY="$original/qemu/runtime/usr/bin/qemu-system-x86_64" \
  INITIAL_TASK_IDENTITY_OUTPUT="$output" \
  INITIAL_TASK_IDENTITY_REPLAY_OUTPUT="$replay"
```

All four path variables denote absolute restored or fresh locations outside the source checkout. The workflow supplies these paths directly and preserves the exact original runtime105 location.

The campaign builds the three retained nochild objects and composes runtime108, qualifies the ordinary-buffer identity component and its saved negative controls, then composes runtime109. It binds a fresh execution clock, executes the four identity guests and the complete 24 retained guests, and runs the two saved-data readers.

The saved-only target has no build prerequisite:

```sh
make -j1 -f tools/disk_init_initial_task_identity_v1.mk \
  replay-disk-init-initial-task-identity-v1 \
  INITIAL_TASK_IDENTITY_OUTPUT="$output" \
  INITIAL_TASK_IDENTITY_REPLAY_OUTPUT="$replay"
```

This target requires the completed reports and their bound artifacts to remain available. It first creates the fresh replay output directory, then reads the reports. A missing or rejected report may leave that directory behind. It does not build missing prerequisites. Existing replay output is rejected.

## Entry qualification and preserved failures

The isolated staging qualification executed nine real CLI commands:

| Command | Observed result |
| --- | --- |
| Install the 82-path overlay | Success |
| Bind the 17 consumer paths | Success |
| Install the 34 identity paths and three entrypoints | Success |
| Read the complete saved stage | Success |
| Candidate source-content drift | Refused |
| Attempted protected-path overlap | Refused |
| Reuse of the existing output directory | Refused |
| Installed-source drift during saved readback | Refused |
| Final readback after restoring the test changes | Success |

All 617 original sources, the retained additions, and the original build report remained unchanged. The complete final file inventory and all five successful and four refused command records are preserved.

The first isolated staging fixture stopped before any stager invocation because its initial source union omitted an old runtime108-only consumer. Its original partial fixture and failure remain in the evidence. The succeeding fixture obtained each missing dependency only from an already qualified source with the exact expected bytes and hash.

The first clock-CLI launch had an unknown historical execution outcome. Its original request was retired with the official launch fence. A separate reconciliation checked that the old unit, named container, and all expected outputs were absent. The original request was not replayed. The new attempt used a new output location and reread both the exact fence and reconciliation before starting. The unknown historical outcome remains recorded.

The terminal CLI result, actual staging records, original build reports, launch receipts, and complete archive readback are in [the CI qualification directory](../validation/runtime109-initial-task-identity-ci-20270101/). The archive reader verifies every member's path, size, mode, and hash without extraction or target execution.

The Make file passed a dry run. The workflow passed YAML parsing, syntax checks for all 12 shell blocks, and syntax checking of its one embedded Python block. These preparation checks do not establish a hosted campaign result. The qualification records zero new HIA compiler invocations, native component calls, and guest executions; the previously published production campaign retains its own execution counts.
