# Bounded guest PIT-to-task dispatch (HOLD)

The independently built PIT task fixture extends the existing single-CPU IRQ0
test. The baseline boot and original PIT-only images are not changed.
It starts with two suspended, preallocated CPL0 continuations. A is due at
tick two; B is due at tick one. Each real PIT one-shot is delivered through
the 8259 PIC and the native HIA-generated IDT vector 0x20. The handler verifies
the hardware in-service bit, saved idle instruction boundary, CS, and IF,
then sends a specific EOI.

The compiled `src/guest_pit_dispatch.hepta` selector reads tick, the two
task states, and their deadlines. It selects a blocked task only at or after
its deadline, with slot A first if both are eligible. On each real IRQ,
the assembly bridge installs a return trampoline in the verified interrupt
frame. IRETQ reaches that trampoline, which jumps to the selected
continuation on a dedicated stack. Each continuation verifies its tick,
blocked state, live stack location and lower guard word, marks itself done,
and returns to the idle stack. The idle observer requires B then A, two
dispatches, two completed task states, and both acknowledged IRQs.

PC and Q35 must each pass once and reject all three separately built
controls: native selection ignores A's deadline; the IRQ returns to idle
without dispatch; the selected continuation runs without switching stacks.
The last two negatives retain the real IRQ path and native selection.
Serial comparison requires the matching exit status and exactly one
dispatch marker for each case.

```sh
make -j2 test-guest-pit-dispatch HEPTA_COMPILER=/path/to/native-compiler
```

This is a bounded IRQ-to-continuation witness, not a general scheduler:
one CPU, two fixed CPL0 tasks, no context preemption, task allocation,
runnable queue, interrupt concurrency, SMP ownership, user tasks, or clock ABI.
