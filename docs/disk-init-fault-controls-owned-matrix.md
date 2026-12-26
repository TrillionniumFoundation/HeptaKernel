# Runtime102 owned-buffer consumer adapter

The fault-controls runtime102 candidate has a separate entry point for five
unchanged-image owned-buffer campaigns. It runs the original `run_case` and
complete `observe` bodies against the real 102-object candidate. The original
101-object baseline and retained source roles remain separate; no report or
verifier is relabeled.

## Closed campaign

The following five targets come from the current 83-target
`requested_runtime_targets` inventory in
`.github/workflows/native-ext2-vfs-syscall.yml`. The adapter verifies their
actual recipes in `tools/disk_init_runtime.mk`, including the `--owned-paths`
selection that distinguishes pathname c/d workloads from stat a/b workloads.
Workflow targets and guest boots are different counts.

| Existing target | Original variants | Calls per variant | New boots | Calls / returns |
| --- | --- | --- | ---: | ---: |
| `test-disk-init-owned-fstat-runtime` | a / b | 36 / 34 | 4 | 140 / 140 |
| `test-disk-init-owned-pio-runtime` | a / b | 38 / 37 | 4 | 150 / 150 |
| `test-disk-init-owned-stat-runtime` | a / b | 36 / 37 | 4 | 146 / 146 |
| `test-disk-init-owned-path-runtime` | c / d | 33 / 28 | 4 | 122 / 122 |
| `test-disk-init-owned-open-runtime` | a / b | 29 / 27 | 4 | 112 / 112 |
| Total | Ten original programs on PC and Q35 | | 20 | 670 / 670 |

Every a/c workload retains 64 MiB RAM, 1 KiB ext2 blocks and no module. Every
b/d workload retains 32 MiB RAM, 4 KiB blocks and a 1 KiB module. All cases use
the same candidate image, writable media, one CPU and TCG, with the original
300-second timeout and before/after comparison of the entire backing disk.

The table describes requirements, not credited executions. Adding this driver
or assembling user stimulus fixtures earns no native HIA or guest execution
credit. Baseline34, memory16, PMM10, VFS14 and historical candidates remain
separate campaigns.

## Original observers and semantics

The candidate-aware baseline34 selector runs the candidate's original full
verifier, including the original101 verifier on its original report. The
owned observers and their primary oracles must load at their retained baseline
paths and have the same bytes as the reviewed checkout. The owned-path group
uses the actual stat observer with its original c/d programs. The open observer
uses that same complete memory observer with its original oracle argument.

The adapter checks the original 101-object graph and 64-object VM predecessor,
exact owned fstat/metadata/open imports, retained usercopy and positional-I/O
symbols, all original objects, and unchanged writable state. It records the
original `frozen-open` model and rejects normalized-open selection. It does not
change provider slots, oracle globals or historical source files.

Original campaign acceptance conditions remain in force. These include fstat's
70 calls, 66 owned calls, 26 successes, 3,324 copied bytes and original refusal
counts; positional I/O's six whole-page transfers; and the original metadata,
pathname, noncontiguous transfer, short-prefix and open-refusal coverage.
The original observers retain all page, permission, allocator, VFS state,
register, partial-copy and errno checks. The old main functions' baseline101
selectors are not executed.

## Complete stimulus and evidence binding

All programs are generated after the runtime/source freeze. The adapter
independently derives each original syscall table and pathname-slot encoding,
then compares the program record, saved binary plan, complete actual linked
table and complete loaded ELF text. Pathname slots are bound to both the saved
input bytes and their exact location after the linked request table. This
rejects a changed pathname or action encoding even if its file receipt is
refreshed.

The full QEMU command must match the selected image, board, RAM, disk and module.
The existing strict QMP reader accounts for every command, reply, physical read,
dump and paused interval, including original loader prediction reads. Every
CPU/PIC observation and all initial and anonymous physical-frame dumps are
bound to the actual stopped interval.

Saved replay calls the original complete observers again in temporary
directories. It compares every returned observation and the complete
`expected-calls.json`, `expected-memory.json` and `observations.json`; open
also repeats `expected-open-calls.json`. It independently reconstructs the
complete original page-prediction record, including freed anonymous pages
whose contents are still checked, and rejects native results as expected
allocator input. The six initial frames must remain retained.

The complete artifact, source and nine-tool inventories are checked before
and after replay, along with candidate/baseline receipts and the frozen open
model. Replay modifies no original artifact and adds zero guest, compiler or
native host executions.

## Commands

Run the local controls:

```sh
make -f tools/disk_init_fault_controls_owned.mk \
  test-disk-init-fault-controls-owned-unit
```

Run all twenty cases in a fresh Python process and a new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_owned.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-owned20
```

`--group fstat`, `pio`, `stat`, `path` or `open` selects original groups.
`--case NAME` selects exact cases. `--smoke` selects only `owned-fstat-pc-a`.
These modes are mutually exclusive. Unknown, duplicate and abbreviated
selections are refused; a subset cannot acquire complete-owned20 credit.

Replay a saved report:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_owned.py \
  --verify-report /absolute/new-runtime102-owned20/report.json
```

Make execution/replay targets are `test-disk-init-fault-controls-owned` and
`verify-disk-init-fault-controls-owned`. Variables are
`FAULT_OWNED_RUNTIME_REPORT`, `FAULT_OWNED_QEMU`, `FAULT_OWNED_QEMU_BINARY` and
`FAULT_OWNED_OUTPUT`.

## Validation and remaining gates

Eleven local tests cover exact plans/counts, source recipes, RAM/module/media
configurations, subset and initial-frame-release refusals, frozen-open
selection, and complete physical prediction provenance. They assemble all ten
original user programs and reject altered actions, variants, syscall tables
and pathname slots, including changed files with recomputed receipts. These
are adapter and stimulus tests with no native HIA or guest execution credit.

Only a complete successful campaign and saved replay may set
`full_owned20_matrix_qualified`. Reports keep `runtime_qualified: false`,
`full_runtime_consumer_matrix_qualified: false`, `default_profile_changed:
false`, and whole-Linux acceptance `HOLD`. Vectored and ioctl consumers, static
refusal variants, remaining current-workflow targets, initial six-frame
release, general supervisor fault recovery, scheduler/SMP and default promotion
remain separate obligations.

## Actual runtime102 result, 2026-12-26

The complete twenty-case campaign passed on the unchanged 102-object runtime:
all original `pc`/`q35` fstat, positional I/O, stat, pathname and frozen-open
cases, with 670 syscalls, 670 completed returns, 198 errno results and 39,132
native copied bytes. Whole-state comparisons covered 491,520 initial-frame,
245,760 anonymous-physical and 107,200 return-register bytes. Saved replay
passed for all twenty cases and sixty retained anonymous frames, adding zero
guest, compiler or native-host executions.

The sole authoritative `ai395` job `1a2b4719e56-d253-35426` exited zero after
343.96812012400187 seconds from adapter commit
`db112b8f6e83f18fd5a9e77be03ea4722651f8e6`. Its complete 14,467,330-byte
aggregate has SHA-256
`8c75edeeb01f190e0762946143304724edc651077900623e4163edda46dc615b`.
Exact launch, final process state, all twenty case identities and counters,
source bindings, complete small logs and replay receipt are published in
[`validation/runtime102-owned20-20261226`](../validation/runtime102-owned20-20261226/README.md).
The full original corpus remains on `ai395`; none of the broader acceptance
gates is promoted by this result.
