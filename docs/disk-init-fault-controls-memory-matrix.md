# Runtime102 stop and memory consumer adapter

The fault-controls candidate has an additive entry point for four further
existing runtime consumer campaigns. It uses the actual 102-object build and
the unchanged original stop, anonymous-memory, mprotect and permission-fault
observers. It keeps the candidate report, original 101-object baseline and
retained source paths distinct.

## Closed campaign

The target names below come from `requested_runtime_targets` in the current
`.github/workflows/native-ext2-vfs-syscall.yml` and their actual recipes in
`tools/disk_init_runtime.mk`. The adapter verifies both inventories and saves
their identities. This workflow contains 83 targets. The separate
owned-getcwd102 candidate and its historical 82-target obligations are not
inputs to this campaign.

| Existing target | New boots | Required syscalls / returns | Observation |
| --- | ---: | ---: | --- |
| `test-disk-init-stop-paths` | 4 | 0 / 0 | PC and Q35, UD2 and INT3 rejected by the DPL0 gate; four actual exceptions and native fail-stops |
| `test-disk-init-anon-runtime` | 4 | 132 / 132 | Original a/b mmap and munmap programs, complete ownership and page-content observations |
| `test-disk-init-mprotect-runtime` | 4 | 140 / 140 | Original a/b permission lifecycle programs, independent publication and allocator models |
| `test-disk-init-mprotect-faults` | 4 | 8 / 8 | PC and Q35 write-to-RO and read-from-NONE faults, all nine retained owners and unchanged anonymous contents |
| Total | 16 | 280 / 280 | Eight delivered exceptions and eight observed native stop calls |

The table gives qualification requirements, not executions credited by adding
the driver. No result from baseline34, runtime103, the older eight-case
fault-controls trace campaign, or copied-data tests counts toward these boots.
The source and unit checks execute no QEMU guest and compile no HIA component.

The anonymous and mprotect lifecycle cases retain their original 64/32 MiB RAM,
1/4 KiB ext2 blocks and absent/1 KiB module combinations. Their original writable
media setting remains in force. Stop and permission-fault cases retain readonly
media, 64 MiB RAM, and PC/1 KiB or Q35/4 KiB disks. All cases compare the entire
backing disk before and after execution.

## Source and report roles

The adapter first uses the candidate-aware baseline34 selector. That selector
runs the candidate's original full verifier, including the original101 verifier
on the original baseline. It never presents a synthetic 101-object report to
the candidate's consumers.

Each of the four additional observers is loaded at its retained baseline
pathname. Its bytes must match the reviewed implementation in the adapter
checkout. Cached modules from another root are refused. The allocator, PMM
and anonymous-state reference modules must also retain their original source
roles. Source snapshots cover the imported observer dependencies, both
adapters, the current workflow and runtime recipes.

The original anonymous, mprotect and permission-fault `run_case` functions run
unchanged. The stop campaign's main contains its live loop inline; the adapter
uses that same stimulus, disk construction, live runner and complete observer.
The old main functions' 101-object report selection is replaced by the explicit
candidate entry point. No verifier function or observer global is monkeypatched.
Reports state `original_consumer_main_executed: false` and
`original_observer_bodies_reused: true`.

Before execution, the adapter checks the original VM syscall contract and
anonymous virtual window, the candidate's retained 101 complete objects, its
unchanged writable storage, its HIA stop call and the separate HIA fault-controls
capture path. The default profile remains unchanged.

## Machine and saved-evidence checks

Every case binds the complete loaded user text to its linked ELF. The lifecycle
cases additionally bind the original full syscall plan to both the saved plan
and the actual table in the loaded code. Stop and permission cases bind the
selected fault opcode and original case ordinal. Permission cases bind the
independent request history and both real syscall instruction boundaries.

The machine reader requires exact QEMU arguments, the same runtime image,
the original RAM/module/media configuration, launch timing, and original
180/300-second timeout. The existing strict QMP journal reader accounts for
each successful command, physical read, dump, CPU/PIC observation and stopped
interval. Readback compares all original case reports and artifact files,
both runtime reports, source snapshots and the complete nine-tool inventory.

Saved readback runs the unchanged complete observers again. The stop observer
reads its original directory without writing; the others regenerate their
complete observations, expected-call records and VM records in temporary
directories and compare the bytes. Original files are inventoried before and
after replay. Saved replay adds zero guest, compiler or native host executions.

## Commands

Run the local adapter controls:

```sh
make -f tools/disk_init_fault_controls_memory.mk \
  test-disk-init-fault-controls-memory-unit
```

Run all sixteen new cases in a fresh Python process and a new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_memory.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-memory16
```

`--group stop`, `anon`, `mprotect` or `permission-fault` selects original groups.
`--case NAME` selects exact cases. `--smoke` selects only `stop-pc-ud2`.
These modes are mutually exclusive; unknown, duplicate and abbreviated
report options are refused. A subset cannot acquire complete-memory16 credit.

Replay a saved result:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_memory.py \
  --verify-report /absolute/new-runtime102-memory16/report.json
```

The corresponding make targets are `test-disk-init-fault-controls-memory`
and `verify-disk-init-fault-controls-memory`; variables are
`FAULT_MEMORY_RUNTIME_REPORT`, `FAULT_MEMORY_QEMU`,
`FAULT_MEMORY_QEMU_BINARY` and `FAULT_MEMORY_OUTPUT`.

## Validation and remaining gates

The eleven local control tests pass. They check the independent complete totals,
original board/RAM/module/disk combinations, current workflow and recipe roles,
subset promotion refusal, wrong images and counts, changed exception semantics,
cached modules from another root and modified retained source. They also use
the original user-program assemblers to build eight stimulus fixtures and
reject changed plans, fault ordinals, fault kinds and linked text with recomputed
file receipts. These are adapter and stimulus controls, with no native HIA or
guest execution credit.

Only a complete successful run and replay may set
`full_memory16_matrix_qualified`. All reports retain
`runtime_qualified: false`, `full_runtime_consumer_matrix_qualified: false`,
`default_profile_changed: false` and whole-Linux acceptance `HOLD`.
The separate PMM ten-boot campaign, remaining current-workflow consumers,
initial six-frame release, general fault recovery, scheduler/SMP and default
promotion remain distinct obligations.
