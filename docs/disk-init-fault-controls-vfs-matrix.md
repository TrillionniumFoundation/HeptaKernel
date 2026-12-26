# Runtime102 VFS consumer matrix

The fault-controls runtime102 candidate has an additive entry point for four
existing VFS consumers. Each original `run_case` and complete observer body is
loaded from the retained 101-object baseline source tree and compared byte for
byte with the reviewed checkout. The candidate's full verifier checks the
actual 102-object image and the original baseline verifier checks its own
101-object report. Their source roots and report roles stay distinct.

## Campaign

The four consumers are entries in the current 83-target
`requested_runtime_targets` inventory in
`.github/workflows/native-ext2-vfs-syscall.yml`. The adapter also checks their
actual recipes in `tools/disk_init_runtime.mk`. The current newfstatat recipe
does not pass `--root-paths`, and the large-directory recipe is a guest run.
The adapter rejects both a substituted root-path profile and fixture-only
execution. Workflow targets and guest boots are separate counts.

| Original consumer | New boots | Calls | Completed returns | Principal observation |
| --- | ---: | ---: | ---: | --- |
| Large root directory | 2 | 132 | 132 | `bin` and `vfs` in distinct double-indirect root blocks 268 and 269 |
| Pathname stat | 4 | 118 | 116 | Complete stat, lstat and fstat records, including two terminal exits |
| newfstatat | 4 | 188 | 186 | Original metadata workload, four fixed resident-cwd requests and two terminal exits |
| Usercopy | 4 | 116 | 116 | Original fragmented-page transfer and refusal cases; anonymous pages released |
| **Complete requirement** | **14** | **554** | **550** | **Four nonreturning terminal syscalls** |

Each workload runs on PC and Q35 using the same immutable candidate image and
qualified QEMU 10.0.13 binary. The large-directory workload uses variant a.
Other consumers use their original a and b variants and 1 KiB/4 KiB ext2 block
sizes. RAM remains 64 MiB except for usercopy b, which retains 32 MiB and its
1 KiB loader module. All disks remain writable. Usercopy retains its original
300-second timeout; other cases retain 180 seconds. Every case uses one CPU
with TCG and an external QMP stop, observation and quit.

These counts specify acceptance requirements. A successful actual campaign
and saved replay are required before `full_vfs14_matrix_qualified` becomes true.

## Exact stimulus and observation binding

All source inputs, tools, candidate and original baseline are frozen before
generating user programs. The adapter checks the original complete syscall
plans against their saved tables and actual linked ELF text. It then checks
the loaded user text, data, symbols, ELF layout and snapshot profile against
that linked program. The pathname and newfstatat workloads retain their full
144-byte stat records. Usercopy retains its distinct eight-word syscall table
and original snapshot record width.

For the large-directory case the saved reader independently parses the final
root inode and all 270 logical blocks from the raw ext2 image. It compares all
active root entries with the original filesystem and requires the unique
`bin` and `vfs` records at blocks 268 and 269. Both raw filesystem identities,
the original fsck result and the original movement metadata must agree. The
original fixture builder independently runs e2fsprogs, verifies the three
payloads and preserves every inode reference.

The exact QEMU command is reconstructed, including RAM, board, devices,
module, disk mode and log paths. The original launch receipt, complete stopped
CPU/PIC snapshots, physical dumps and every QMP request/reply remain bound to
the same paused interval. Loader-derived predictions retain their original
provenance and six physical frames. QMP does not write guest memory.

Saved replay invokes the original observer bodies in temporary directories.
It regenerates and compares every original expected-call, expected-stat and
expected-memory record, then compares the full returned observation objects.
The pathname and newfstatat observers do not write an `observations.json` file;
the adapter records their complete returned objects separately as
`vfs-observations.json`, preserving the original case reports. Every original
artifact is inventoried before and after replay. Complete backing-disk bytes,
source snapshots and tool identities are checked again. Replay creates no new
guest, compiler or native host execution.

## Commands

Local source and artifact controls require the assembler/linker plus
`mke2fs`, `debugfs` and `e2fsck`. Existing `MKE2FS`, `DEBUGFS` and `E2FSCK`
environment overrides can select extracted tool directories.

```sh
make -f tools/disk_init_fault_controls_vfs.mk \
  test-disk-init-fault-controls-vfs-unit
```

Run the full campaign in a fresh Python process and new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_vfs.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-vfs14
```

`--group NAME` or `--case NAME` selects exact subsets. Unknown, repeated and
conflicting selections are refused; subsets receive no full-matrix credit.
Replay the saved complete or subset report with:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_vfs.py \
  --verify-report /absolute/new-runtime102-vfs14/report.json
```

The corresponding make targets are `test-disk-init-fault-controls-vfs` and
`verify-disk-init-fault-controls-vfs`, using `FAULT_VFS_RUNTIME_REPORT`,
`FAULT_VFS_QEMU`, `FAULT_VFS_QEMU_BINARY` and `FAULT_VFS_OUTPUT`.

## Local validation

Seven tests pass. They assemble all seven distinct original user workloads,
build an actual large-directory ext2 fixture, exercise the original metadata
preflight, and check complete campaign counts and selection boundaries. The
negative controls alter the saved syscall table, loaded text with recomputed
receipts, raw active directory entries with recomputed image hashes, observed
call/return counts and workflow profiles. They execute zero guests and compile
no native HIA component.

The real fixture check exposed a reader error in the first local draft: the
large-directory parser requires a double-indirect tier and cannot parse the
small original root. The adapter now reads the original root's direct and
single-indirect blocks explicitly before comparing its complete entries with
the final 270-block root. The original parser and fixture builder remain
unchanged.

## Remaining scope

The report retains `runtime_qualified: false`,
`full_runtime_consumer_matrix_qualified: false`,
`default_profile_changed: false` and whole-Linux acceptance `HOLD`. The
usercopy cases retain the initial six frames and require zero actual
supervisor page faults. General fault recovery, general usercopy, physical
reclamation, scheduler/SMP and the remaining workflow consumers require their
own evidence.

## Actual complete campaign, 2026-12-26

The unchanged runtime102 image now passed all 14 cases on qualified QEMU
10.0.13: two large-directory, four path-stat, four newfstatat and four usercopy
boots. Actual totals were 554 syscalls, 550 completed returns and four
nonreturning terminal calls. Complete original-observer saved replay also
passed, with zero additional compiler, guest or native-host calls.

The authoritative `ai395` job `1a2b469eca7-d253-35235` exited zero after
368.0210509749886 seconds from source commit
`982226e273f3655a257fa246d1df2db904647bf1`. Its complete 10,233,838-byte report
has SHA-256
`e20e5a3779be33897902a1b0aef8cc9f5578d64dcb1b9e780232f752c2dae8df`.
All 627 source identities and 3,003 original artifacts remain retained on the
operator host. Exact launch/process state, complete small logs, all case
identities/counts and saved replay are in
[`validation/runtime102-vfs14-20261226`](../validation/runtime102-vfs14-20261226/README.md).

`full_vfs14_matrix_qualified` is true; newfstatat retains the original
`root_paths: false` mode and all broader scope gates above remain unchanged.
Fourteen is the guest-case count for four workflow targets, separate from the
83-target inventory.
