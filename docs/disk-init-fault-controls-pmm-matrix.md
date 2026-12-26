# Runtime102 PMM consumer adapter

The fault-controls runtime102 candidate has a separate entry point for the
original `test-disk-init-pmm-runtime` campaign. It calls the unchanged original
`run_case`, PMM observer, independent allocator and claim models, timer observer,
and retained-copy corruption controls. The actual 102-object candidate, its
original 101-object baseline, and their retained source paths remain distinct.

## Closed campaign

This campaign is one target in the current 83-target
`requested_runtime_targets` inventory in
`.github/workflows/native-ext2-vfs-syscall.yml`. The adapter checks that target
and its actual recipe in `tools/disk_init_runtime.mk`, then records both source
identities. The separate owned-getcwd102 candidate and its historical target
inventory are not inputs to this campaign. Workflow targets and guest boots
are different counts.

Each row below runs once on PC and once on Q35. All cases retain the original
image, writable-media configuration, single CPU, TCG execution, and complete
before/after backing-disk comparison. QMP observes memory and controls
stop/resume/quit; it does not write guest memory.

| RAM | ext2 blocks | Module | Snapshots per boot | Calls / returns per boot | Observation |
| --- | --- | --- | ---: | ---: | --- |
| 16 MiB | 1 KiB | None | 2 | 66 / 66 | Original a program and six-frame claim |
| 32 MiB | 4 KiB | 1 KiB | 2 | 88 / 88 | Original b program and loader module |
| 64 MiB | 1 KiB | 4 KiB | 2 | 66 / 66 | Original a program and loader module |
| 96 MiB | 4 KiB | None | 2 | 88 / 88 | Allocator still capped at physical address `0x4000000` |
| 8 MiB | 1 KiB | None | 1 | 0 / 0 | Early memory refusal before PMM initialization or user entry |

The complete requirements are 10 new boots, 18 stopped snapshots, 616 syscalls
and 616 completed returns, 8 PMM initializations, 8 six-frame claims, 48 allocated
user pages including 8 stack pages, 4 modules, and 2 early refusals. There are no
page frees. The original positive cases execute 53 retained-copy corruption
controls without a module or 54 with a module, totaling 428 controls. These
requirements do not themselves constitute execution evidence.

On each board, initial free-page counts must strictly increase across the
16/32/64/96 MiB configurations. The original independent loader and interval
models derive the usable arenas and module reservations from actual loader
bytes. Neither a synthetic allocation quota nor a copied native receipt is
used as the expected answer.

## Source and report roles

The baseline34 selector runs the candidate's original complete verifier and
the original101 verifier on its original report. The additional PMM observer
and its allocator, claim and hardware-event dependencies are loaded from that
retained baseline root. Their source bytes must match the reviewed checkout;
modules already cached from another root are refused.

Before execution, the adapter checks the retained complete PMM graph and the
five-object memory-start coordinator, its original three root sizes and
64-bit status, the absence of assembly PMM-claim calls, and all 101 original
objects retained in the candidate. The old main's 101-object selector is not
run. The original observer body is reused unchanged, with no replaced validator
function or modified observer global.

The source freeze covers both adapters, the original imported dependencies,
the new runner, the current workflow and runtime recipes. The complete tool
inventory includes Python, the assembler/linker/disassembler, ext2 utilities,
and both the qualified QEMU wrapper and its pinned 10.0.13 binary.

## Two stopped boundaries and saved replay

Every program is generated after the source and runtime freeze. The adapter
binds the complete original syscall plan to the saved plan and actual linked
ELF text, the loaded program to that linked text, and the original timer delay,
idle registers, flags and base-program record. It preserves all RAM, module,
board, disk and 180-second timeout settings.

The strict QMP reader accounts for every command, reply, physical read and
dump, including actual loader prediction inputs. Each snapshot's complete
CPU/PIC text and physical dumps must belong to its own paused interval. The
PMM-specific reader also binds the post-dump tick read to that same interval;
there must be exactly one such read, after every dump. The first running tick
read must match the saved idle-detection tick. The first snapshot follows at
least three additional ticks and the second follows at least eight more.
Low-memory refusals must have zero ticks and no idle-detection credit.

Saved replay reruns the original complete observers and all 428 original
corruption controls against retained copies. It rechecks every original
case-report field and regenerates the complete expected-call records in
temporary directories. Across resumed IRQ service it compares all 15 original
state roots, all six complete allocated user frames, and the last 160-byte
syscall frame. It also repeats the actual hardware-event count, CPL3 interrupt
checks, workload interleaving requirement and 96 MiB upper-bound check.

Original artifacts are inventoried before and after replay. Source, tool,
candidate and baseline identities are checked again. Replay adds zero guest,
compiler or native host executions and does not modify original artifacts.

## Commands

Run the local adapter controls:

```sh
make -f tools/disk_init_fault_controls_pmm.mk \
  test-disk-init-fault-controls-pmm-unit
```

Run the complete campaign in a fresh Python process and new output directory:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_pmm.py \
  --runtime-report /absolute/runtime102/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-runtime102-pmm10
```

`--case NAME` selects exact cases; `--smoke` selects only `pmm-pc-16m`. These
options are mutually exclusive. Unknown or duplicate cases and abbreviated
report options are refused. A subset cannot acquire complete-PMM10 credit.

Replay the saved report:

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_pmm.py \
  --verify-report /absolute/new-runtime102-pmm10/report.json
```

The make execution and replay targets are
`test-disk-init-fault-controls-pmm` and
`verify-disk-init-fault-controls-pmm`. Variables are
`FAULT_PMM_RUNTIME_REPORT`, `FAULT_PMM_QEMU`, `FAULT_PMM_QEMU_BINARY` and
`FAULT_PMM_OUTPUT`.

## Validation and remaining gates

Twelve local tests pass. They cover the independent complete counts, unchanged
RAM/module/disk configurations, actual workflow and recipe roles, all original
cross-snapshot roots, subset/scope refusals, missing observations or controls,
and targeted QMP tick chronology mutations. Synthetic protocol tests execute
no guest and compile no native HIA component.

Only a complete successful run and saved replay may set
`full_pmm10_matrix_qualified`. Reports keep `runtime_qualified: false`,
`full_runtime_consumer_matrix_qualified: false`, `default_profile_changed:
false`, and whole-Linux acceptance `HOLD`. Initial six-frame release, general
memory management, physical reclamation, scheduler/SMP, the remaining current
workflow consumers and default promotion remain separate obligations.

## Actual complete campaign, 2026-12-26

The unchanged runtime102 image completed all ten PMM boots and all 18 saved
snapshots on qualified QEMU 10.0.13. The original observers confirmed 616
syscalls and returns, 428 retained-copy corruption controls, eight native PMM
initializations and six-frame user-memory claims, 48 user-page allocations
including eight stack pages, four module-bearing cases and two early-memory
refusals. There were 1,505 actual CPL3 interrupts, 70 additional idle interrupts
and zero page frees. The producer's complete saved replay passed without
additional compiler, guest or native-host executions.

The authoritative `ai395` job `1a2b461f638-d253-35048` exited zero from source
`f91f3425b37a814588476b7ef24c0d9181e4fce6`. Its original report contains
13,698,393 bytes, SHA-256
`8c60e8f8f0b4c210eecd36c2b8711cb66210d0d318a1584999b14635446dbec9`.
Exact launch/process state, all case identities/counts, complete small logs and
the saved replay are in
[`validation/runtime102-pmm10-20261226`](../validation/runtime102-pmm10-20261226/README.md).
The operator host retains all 2,513 original artifacts and 616 source identities.

`full_pmm10_matrix_qualified` is now true. The broader runtime, default,
reclamation and scheduler/SMP gates above remain unchanged. These ten cases
cover one current workflow target; the 83-target inventory is a separate count.
