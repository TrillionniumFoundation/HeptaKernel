# Bounded hardware timer wake witness (HOLD)

Run `make test-guest-pit-irq HEPTA_COMPILER=/absolute/path/to/native-compiler`.
The compiler is checked against the foundation pin. The workflow retains image
hashes, bootstrap receipt and raw guest logs for both QEMU PC and Q35.

One vCPU uses a temporary supervisor-only, private legacy PIC/PIT setup.
The existing native HIA IDT installer writes vector 0x20. The non-HIA x86 bridge
then arms PIT channel 0 twice in hardware one-shot mode, waits with `sti; hlt`,
and returns via `iretq`. The handler validates the saved continuation, kernel
CS, enabled IF, and PIC IRQ0 in-service bit; the consumer validates one observed
wake per shot and checks that the in-service bit cleared after return. Missing
EOI and missing wake accounting each have a separate compiled negative control.
A timeout or an ordinary exception does not satisfy either control.

This is a guest CPU-idle timer interrupt witness, not a scheduled task wake.
PIT/PIC ownership, port I/O, interrupt entry/return and the in-memory counter
remain fixture assembly. It does not close LAPIC/HPET support, SMP interrupt
routing, timer queues, scheduler dispatch, userspace wakeup or Linux acceptance.
