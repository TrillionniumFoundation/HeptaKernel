# Native x86 owner terminal handoff v1

This additive fixture connects the bounded current-frame owner IRQ path to a
nonreturning terminal on a separate control stack. It is a single-BSP experiment
with two permanent integer task contexts. It does not enable a production
scheduler, free or reuse task allocations, qualify SMP, or complete the Linux
kernel rewrite.

## Qualification state

The candidate builds with the qualified original kernel compiler and the
separately qualified RF IRQ compiler. Complete provider text, native exports,
caller relocations, frozen parent source, ELF64/ELF32 sections, and original BSS
offsets bind successfully. The image is 135,324 bytes with SHA-256
`a401c0cac8174ff25da6861409cc9e7695d8840c8345bdc6f6e0828364f3dae8`.

The 20 retained-reader/source test methods pass, including 512 individual ISR/IRR
bit injections. These synthetic controls execute no guest. The complete native
PC/Q35 campaign now passes in the explicit instruction-count clock profile:
2 genuine guest boots, 16 hardware IRQs, 2 terminal native releases, 2 stale
release refusals and 4 native quiet calls. Both full physical/QMP readers and
saved-report replay pass. The retained report is
`/mnt/data/owner-terminal-live-r5/report.json`; saved replay adds zero executions.
No earlier IRQ or sequential lifecycle report is substituted for this campaign.
The [published retained-data package](../validation/native-owner-terminal-20261226/README.md)
contains the complete r5 artifact census and raw observations; failure attempts
have separate metadata summaries that explicitly do not stand in for raw logs.

Earlier attempts remain separate evidence: r1 failed the unchanged pre-owner
calibration; r2 reached its terminal but lacked an observable final TB boundary;
r3 passed the complete PC reader while Q35 failed pre-owner calibration; r4
reached the terminal under icount but exposed a previously unsupported stopped
TB retry form. The explicit completion branch and narrow icount notification
binding fix those two observation gaps. The r5 pair is a fresh campaign after
both fixes, not a merger of successful pieces from failed campaigns.

## Lifetime boundary and exact sequence

The existing current-frame fixture acquires epoch 3 inside its first genuine
IRQ, validates actual raw frames, selects the other task through the HIA owner,
acknowledges the timer through HIA EOI, and returns through the RF-qualified
native IRET object. It deliberately retains epoch 3. Earlier sequential lifecycle
tests release epochs without entering their managed task stacks.

This candidate combines actual task execution with release after abandoning
the task stack and detaching the old continuations:

1. The eighth genuine IRQ selects task 0. The assembly fixture masks the timer
   LVT, disarms its initial count, and checks LVT and counts before the existing
   native EOI. It never clears pending IRR bits to manufacture quiescence.
2. The unchanged native IRQ object restores the selected frame and executes
   IRET. Task 0 reaches the terminal branch with its 15 original GPR canaries,
   original stack pointer, and IF enabled.
3. The terminal executes CLI and replaces RSP through a direct JMP path with
   the top of an independent 64 KiB control stack. No CALL or retained return
   address crosses this stack boundary.
4. The control path checks epoch 3, eight complete publications/IRQs, task
   progress and the expected triad. It snapshots both entire 16,392-byte task
   allocations, the 80-byte registration and the 24-byte triad. It redirects
   the dispatch slot and all 256 IDT gates to a nonreturning failure handler.
5. The actual HIA `hia_owner_terminal_quiet` observes IF, xAPIC/BSP identity,
   software enablement, TPR, timer mask/counts, all eight ISR banks, all eight IRR
   banks and both legacy PIC masks. A full-width return of zero is required.
   Separate assembly observations retain these hardware words for the reader.
6. The actual HIA `hia_owner_lease_step(registration, 3, 1)` must return 4 and
   change the epoch to 4. Repeating the same stale release must return zero and
   leave epoch 4 intact. The fixture never resets or repairs the epoch.
7. The HIA quiet function must return zero again. The fixture snapshots the same
   complete allocations and registration, observes frozen progress, and halts
   on the control stack. Both task allocations remain permanently allocated.

Timer masking, stack transport, route detachment and observation are explicit
assembly fixture operations. Owner admission/mutation, initial restore, IRQ
restore/IRET, EOI and quiet admission execute whole HIA-generated objects. This
is not an all-HIA production scheduler.

## Source, object and observation binding

`tools/x86_owner_terminal_source.py` freezes the complete parent caller at
SHA-256 `372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587`.
Three exact edits add two task branches and the final-IRQ timer stop, followed
by an appended terminal fragment. Their inverse recovers every original parent
byte. Original shared source and reader files are unchanged.

`tools/x86_owner_terminal_build.py` verifies owner/quiet reports, fresh-compiles
schedule/restore/RF IRQ providers twice each, and links all five complete
providers. It checks exact compiler roles and commands, alias commands, retained
logs, frozen linker, native export extents, absence of HIA metadata and complete
native text. Every allocated caller section is reconstructed from its complete
ELF relocations in both final formats. Original BSS offsets remain fixed; terminal
storage is appended after the complete original prefix.

The original IRQ reader consumes the entire pre-terminal trace with its original
point vocabulary. The new reader independently checks the terminal suffix,
including real selected task entry, IF transition, separate stack, full-width
native arguments/results and preserved callee-saved GPRs. Both readers bind
stopped-before-execution TCG notifications to identical retries without counting
them as executed instructions.

The live runner executes exactly one PC and one Q35 guest with one BSP, qemu64,
TCG and 64 MiB RAM. Its separately declared clock profile is
`-icount shift=3,align=off,sleep=off`; exact argv and report fields bind this
instruction-count clock. Earlier wall-clock runs sometimes failed the unchanged
PIT/APIC elapsed-overhead or sample-ratio guards before owner initialization.
Their failed reports remain retained. No calibration guard was relaxed and this
profile is not claimed to match the previous wall-clock campaign environment.
The canonical QEMU role checker runs the retained complete
signed-package verifier and binds wrapper/binary/source/package roles before
selecting the emulator and during saved replay. It records source/tool inputs,
exact launch commands, raw and decoded QMP traffic, execution/hardware traces,
CPU/PIC observations and complete immutable-image/BSS dumps. The host does not
write guest memory or inject task frames. Failed boots retain their machine
record, launch identity and complete artifact census.

Final validation requires epoch 4, all routes detached, IF clear, no subsequent
interrupt/exception, both quiet observations, and a CPU halted on the control
stack. It compares both complete abandoned task allocations across before/after
snapshots and final dumps, binds each last raw frame to its genuine IRQ capture,
and checks unchanged registration/triad, fixed progress, guards and original
page tables. Raw QMP wire, response/dump attribution and artifact/source
inventories must match exactly. Saved verification adds zero new executions.

Under this clock, QEMU can stop a TB before executing it and retry the same
guest state in a newly translated TB with a smaller instruction budget. The
additive reader follows QEMU 10.0.13's
[flag definitions](https://github.com/qemu/qemu/blob/v10.0.13/include/exec/translation-block.h)
and [execution path](https://github.com/qemu/qemu/blob/v10.0.13/accel/tcg/cpu-exec.c):
`CF_COUNT_MASK` is `0x1ff` and `CF_USE_ICOUNT` is `0x2000`. It requires the same
CPU, guest RIP, context, symbol, complete architectural dump, all non-count
cflags, and a strictly smaller nonzero instruction count. Only the explicitly
stopped, unexecuted notification is omitted from the old reader's input; every
actual record remains byte-identical. Raw trace offsets, both headers, flags,
CPU state and zero execution credit are retained in a normalization receipt.
The original reader is unchanged. Negative controls reject changed registers,
RIP, CPU, non-count flags, missing stop/retry and dropped executed records.

## Reproduction

Use existing qualified owner, quiet, RF compiler and QEMU reports. Output paths
must be new directories.

```sh
python3 tools/x86_owner_terminal_source.py
python3 -m unittest discover -s tests -p test_x86_owner_terminal_evidence.py -v
python3 tests/test_x86_owner_terminal_qemu.py \
  --owner-report /absolute/owner/report.json \
  --rf-compiler-dir /absolute/kernel-rf-compiler \
  --quiet-report /absolute/quiet/report.json \
  --qemu-report /absolute/qemu/report-r2.json \
  --output /absolute/terminal-live
python3 tests/test_x86_owner_terminal_qemu.py \
  --verify-report /absolute/terminal-live/report.json
```

The build-only entry point `tools/x86_owner_terminal_build.py` accepts the same
owner/RF/quiet/output arguments and adds zero guest executions. Source, reader
and CLI accept explicit repository/support roots with canonical module-role
binding; mixed import roles are refused.

## Remaining scope

Even a PC/Q35 PASS proves only this fixed terminal with permanent storage. It
does not prove physical reclamation, allocator reuse, epoch reacquisition,
multi-core ownership, NMI/SMI handling, general device interrupt teardown,
userspace/FPU context lifetime, or integration into the default kernel path.
Unexpected exception quarantine is not general exception recovery. The broader
scheduler/lifetime and whole-Linux acceptance gates remain HOLD.
