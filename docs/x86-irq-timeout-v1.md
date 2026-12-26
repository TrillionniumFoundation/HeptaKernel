# IRQ0 deadline and ready-set qualification

A one-CPU PC or Q35 guest admits a task, claims generation 2, arms its
32-tick deadline and commits the blocked state. A second selection must
find no runnable task. HIA installs a 64-bit interrupt gate at vector 32,
sets up the GS callback, remaps the PIC and programs PIT channel 0 in
mode 2 with divisor 1193. Only IRQ0 is unmasked. The fixture supplies the
initial stack and fixed link addresses. The controller and interrupt
handler are HIA.

The idle loop enables interrupts and waits for a bounded number of
iterations. On each external interrupt the handler requires IF clear
and only bit 0 set in the master in-service register. It calls the
same deadline operation as the concurrency suite. Ticks 1 through 31
must return EAGAIN. Tick 32 must wake the task, record the last tick
and mask IRQ0. Each delivery receives an EOI. After returning through
the same integer frame the idle controller disables interrupts and
claims the task at generation 3. No assembly handler updates the clock.

Build the dedicated gate as described in x86-irqclock.md. Replay from
the repository root with the pinned guest compiler and QEMU wrapper.

```sh
python3 -I -B -S tests/test_x86_irq_timeout.py \
  --compiler "$KERNEL_COMPILER" --qemu "$QEMU" --gate "$CLOCK/clock-entry.o" \
  --output validation/x86-irq-timeout-20261226 --replay
```

For a fresh run use a new output path without --replay. Four repeats on
each board at each instruction-count shift (1, 2, 3) check 24 successful
boots. Four more boots exercise the wrong controller and wrong extent.
The archive stores each 4120-byte observation and the entire QEMU
interrupt log. Replay binds all images, selected registers, vector, supervisor
stack, IF, GS, IDT, instruction range and interrupt ordering. All
unexpected words and trailing records are rejected.

This verifies 768 external IRQ0 deliveries, 744 early refusals and 24
wakeups. The interrupted code is an idle loop in a fixed supervisor
mapping. This leaves timer-driven switching between running tasks,
nested interrupts, per-CPU timer programming, wall-clock calibration,
real hardware and general Linux scheduling open.
