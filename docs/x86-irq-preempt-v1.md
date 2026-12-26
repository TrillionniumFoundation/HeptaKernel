# Preempting two supervisor tasks from IRQ0

The two workers never call yield. A single CPU interrupts each worker
with PIT channel 0 and runs the next worker on its own 64 KiB supervisor
stack. The test uses the verified irqclock gate. Its callback returns
the original 160-byte interrupt frame pointer. The HIA scheduler changes
the contents of that frame before IRETQ.

The fixture passes the relocation for the second task's first call site.
The first worker initializes a saved frame with that entry address, stack
top, supervisor selectors and IF set. The launch site is a call to f11
followed by a trap if the worker unexpectedly returns. Both workers
maintain local counters and check their progress against separate atomic
words so that a mismatched resumption fails. The first worker stops the
campaign after the final transfer. The second remains runnable.

## Interrupt policy

1. Check that IF is clear and IRQ0 is in service on the master PIC.
2. Derive the outgoing slot and the next task from tick parity. Require
   the interrupt frame to lie in the upper 16 KiB of the outgoing stack.
3. Release the current ready ticket, select its peer on CPU 0 and check
   the task and CPU fields. Record the generation-bearing ticket.
4. Save the 20 interrupted words, install all 20 words of the selected
   frame, and advance the tick. Mask IRQ0 on the final transfer.
5. Issue EOI and return through the checked hardware gate.

Only the controller can modify the two slots. This path assumes exclusive
access under IF clear. It is not a multi-CPU frame publication protocol.

## Replay

Build the gate using x86-irqclock.md. To launch new guests use an absent
output directory and omit the replay flag.

```sh
python3 -I -S -B tests/test_x86_irq_preempt.py \
  --compiler "$KERNEL_COMPILER" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" \
  --output validation/x86-irq-preempt-20261226 --replay
```

PC and Q35 each exercise three instruction clock shifts and four repeats.
The 24 positive launches cover 1,536 interrupt-driven transfers. Two
invalid inputs per board must leave the complete arena unchanged.
For every delivery the test checks vector, privilege level, PC range and
the alternating stack pointer. It reconstructs the last two saved frames
from the independent QEMU register log, including RF on the stacked flags.
The full arena, all 64 ticket generations and the two progress counters
are checked. Counter values are regression fixtures tied to the pinned
images and emulator. They are unsuitable for estimating CPU speed.

This experiment uses one address space, two trusted integer tasks and
a fixed round-robin policy. No private page tables, FPU or SIMD state,
nested interrupt service, task destruction, user preemption, SMP load
balancing or general Linux scheduler qualification is claimed.
