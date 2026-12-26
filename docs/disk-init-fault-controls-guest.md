# Runtime102 actual fault-control guest campaign

This explicit candidate campaign exercises the appended HIA control-capture
helper through real x86 exception entry in the complete 102-object image.
It retains the original runtime101 disk generator, live QMP driver, exception
observer, syscall observer and 16 KiB private IST stack.

## Required cases

Both PC and Q35 run all three architectural stimuli and an ordinary syscall
program. PC uses a 1 KiB ext2 block size; Q35 uses 4 KiB.

| Case on each board | Delivered event | Required error | Required CR2 | Syscalls |
| --- | --- | ---: | ---: | ---: |
| UD2 | #UD, vector 6 | 0 | 0 | 0 |
| INT3 targeting the existing DPL0 gate | #GP, vector 13 | 26 | 0 | 0 |
| Absolute read from unmapped virtual address 0x60000000 | #PF, vector 14 | 4 | 0x60000000 | 0 |
| Original normal disk program | No fatal exception | — | 0 | 66 on PC; 88 on Q35 |

A complete passing campaign requires eight new boots, six delivered fatal
exceptions, 154 syscall entries and 154 completed returns. The normal programs
must leave the fault record empty and have no filtered fault-path execution.

## Actual native execution evidence

The original live driver runs a separately frozen external launcher. The
launcher verifies the pinned QEMU wrapper/binary and candidate image, retains
the exact actual execution command, and adds only:

    -d int,exec,cpu,nochain
    -dfilter <seven exact one-byte instruction addresses>

The addresses come from the actual candidate ELF and physical binding. They
cover control helper entry/return, publisher entry/return, stop reporter
entry/return and the control-refusal branch. This is QEMU observation; no
production instruction, table, register or record is patched.

Every fatal run must contain exactly these six observed boundaries, in order:

1. Enter native_disk_init_fault_controls with the real capture pointer, lower
   IST bound and upper IST bound.
2. Return at fault_controls_call_return with the full RAX equal to zero.
3. Enter native_disk_init_fault_publish with the original capture/record/runtime
   pointers and all three original view lengths.
4. Return the full packed vector/error diagnostic.
5. Enter native_disk_init_stop_start with that same full diagnostic.
6. Return on the independently derived aligned reporter stack.

All four control registers are checked at all six boundaries. Every boundary
must be CPL0, have the exact instruction pointer and stack pointer, and retain
one complete CPU state. The refusal branch cannot appear in a successful
architectural entry. Missing, repeated, reordered, malformed and undeclared
trace entries are refused. QEMU's empty symbol annotation at local return sites
is handled explicitly; native entry annotations must match the bound export.

## Complete state and artifact checks

The original independent exception observer checks the QEMU hardware exception
log, all fifteen saved general registers, the complete 256-byte published fault
record, the preserved 176-byte normalized IST frame, final callee-saved
registers, reporter return address, unused lower stack, all user pages and
immutable runtime load bytes. The existing TSS/IDT, paging, allocator, activation,
loader alias retirement, timer and resident VFS observations remain required.
The page-fault gate is checked explicitly as a DPL0 IST1 gate.

The selected fault is also bound to every emitted instruction byte, its fixed
register canaries and the actual linked and disk ELF. The normal workload is
bound to its complete original syscall table. Complete backing disks must
remain unchanged.

Saved replay rehashes the full artifact inventory and frozen source snapshots,
requires the complete tool and launch field inventories, and reruns the original
whole-state observers. Strict QMP replay binds exact IDs, monitor commands,
ordered stopped CPU/PIC observations and all physical dump files. This QMP
layer validates the retained decoded journal; the unchanged original live
driver does not retain raw transport bytes.

The fourteen evidence tests cover missing/duplicate/reordered boundaries,
wrong CPU arguments/results/control registers, wrong CPL/IP, hidden malformed
trace rows, an executed refusal branch, altered launcher arguments, and deleted
tool/launch receipts. These controls do not execute changed kernel images.

## Commands

Run the evidence controls:

    python3 -I -S -B tests/test_disk_init_fault_controls_guest_evidence.py

Run a fresh complete campaign against an already built candidate:

    python3 -I -S -B tests/test_guest_disk_init_fault_controls_runtime.py \
      --runtime-report /absolute/runtime102/report.json \
      --qemu /absolute/qualified-qemu/run-qemu \
      --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
      --output /absolute/fresh/guest8

Replay saved artifacts with zero added guest/native executions:

    python3 -I -S -B tests/test_guest_disk_init_fault_controls_runtime.py \
      --verify-report /absolute/guest8/report.json

The explicit make entry point is tools/disk_init_fault_controls_guest_runtime.mk.
Its saved gate requires the complete eight-case totals before replay. A selected
single case is a smoke run and cannot set complete_eight_case_campaign.

## Scope

This campaign covers ordinary fatal exception entry and the returned HIA
capture/publication/stop chain. It does not qualify nested faults, fault recovery,
signals, restart or faultable usercopy. The two normal regressions do not replace
the remaining full runtime matrix. Runtime101 remains the default and
whole-Linux acceptance remains HOLD.
