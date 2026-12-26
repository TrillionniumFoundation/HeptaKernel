# Finite owner retirement after actual task handoffs

This separate fixture composes the [handoff publication gate](x86-owner-handoff-publish-v1.md)
with a one-way end to both task loops. It leaves the original infinite RF
guest, IRQ entry, owner object and default runtime intact. It never frees
or reallocates either task stack.

## Terminal sequence

1. On an even generation of at least eight, task0 stores its retirement
   request and enters a no-return PAUSE loop. A real timer IRQ saves that
   frame, selects task1, publishes the handoff and executes its normal EOI.
2. Task1 must actually run after IRET, with its original GPR canaries, CS,
   SS and task stack. When the request is visible, it disables maskable
   interrupts and jumps to the independent 8 KiB boot control stack.
   The initial restore was one-way. No call into the finalizer has an
   outstanding return address on a task stack.
3. The original HIA timer-stop function f5 masks the periodic APIC timer
   and writes zero initial count. The new HIA quiet check independently
   requires IF clear, the expected APIC MSR in xAPIC mode, BSP ID 0, the
   masked vector, both timer counts zero and all eight ISR plus all eight
   IRR banks empty. A pending interrupt causes permanent quarantine.
4. HIA validates both retirement markers, the parked task0 RIP inside the
   terminal loop, all four guards, the held registration, odd generation,
   the task1 selection, both cells, publication counts and actual callback
   address. Exact compare-and-exchanges detach the dispatch slot, discard
   task0's parked slot and advance phase 3 to phase 5. A late refusal may
   leave a partial detach. The caller never retries it.
5. The original native f21 receives the permanent registration, expected
   held token 3 and release operation 1. Only return 4 leads to clearing
   the local held latch, phase 6 and HLT on the control stack. The retained
   f26 result and selected pointer remain diagnostic history. No task can
   be scheduled from that terminal loop.

The argument and pointer geometry checks are necessary conditions. The code
relies on actual caller-owned, stable, mapped RAM and trusted linked labels.
The six-argument retirement function alone cannot prove an IRQ happened or
that the caller left a stack. The instruction trace, physical dumps and the
fixed one-vCPU fixture supply that evidence. The test makes no SMP, NMI,
SMI, DMA, arbitrary writer, allocator lifetime or general task exit claim.

## Verification

~~~sh
python3 tests/test_x86_owner_terminal_retire.py \
  --compiler "$HIA_COMPILER" --output build/terminal-host
python3 tests/test_x86_owner_terminal_retire_qemu.py \
  --compiler "$HIA_COMPILER" --qemu "$QEMU" --output build/terminal-irq
python3 tests/test_x86_owner_terminal_retire_qemu.py \
  --verify --qemu "$QEMU" --output build/terminal-irq
python3 tests/test_x86_owner_terminal_retire_controls.py --output build/terminal-irq
~~~

Use a fresh output folder per build. The host program calls only the native
retirement data gate on an isolated page. It compared complete mapped bytes
for five passing cases and 7,076 refusals, including every bit of 22 input
fields, replay, generation bounds, parked RIP changes and malformed geometry.
Host observations supply no privileged release credit.

The complete ELF32 SHA-256 was
`a1be80de0dc255f0da29f7d6d6cd4d58341e1ab38dbc2f4b9e609746aafff624`.
The QEMU driver checks the original RF hardware chain plus the HIA observation
and publication calls. It verifies the final switch independently through
the CPU state at the task1 exit, then eleven terminal trace boundaries. The
original wire messages and decoded QMP journal bind the CPU, PIC and two
physical dumps to one stopped interval on each board.

| Board | Real IRQs | Recaptures by next IRQ | Final off-stack release | Halted epoch |
| --- | ---: | ---: | ---: | ---: |
| PC | 9 | 8 | 1 | 4 |
| Q35 | 9 | 8 | 1 | 4 |

The last handoff on each board has an actual task1 continuation. It is
excluded from later-IRQ recaptures. Both physical 160-byte frames exactly
matched their most recent authentic IRQ captures after release. Saved
readback passed and 22 changed evidence copies were rejected. The commands
retain raw traces and dumps locally. Whole-kernel acceptance remains open.
