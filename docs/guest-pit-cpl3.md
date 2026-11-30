# Bounded guest CPL3 PIT switch and resume (HOLD)

Run `make test-guest-pit-cpl3 HEPTA_COMPILER=/path/to/native-compiler`
with the pinned HIA compiler and QEMU x86. The PC and Q35 fixtures each
exercise a fixed single CPU, two CPL3 contexts, one shared address space,
and no loaded user application. The separately compiled HIA objects build
the live IDT, GDT, TSS and user mappings, choose the next context from
the existing five-byte deadline request, and admit the chosen IRET frame.
The x86 assembly bridge acknowledges and rearms the timer, preserves the
integer context, and executes `iretq`.

1. Enter user A on its own stack. A counts its entry before its wait loop.
2. Hardware IRQ0 enters through vector 0x20 on the HIA-configured TSS.RSP0.
   Confirm the PIC's in-service bit, acknowledge it, and copy A's 15 GPRs
   and the CPU's five-word IRET frame before changing the active context.
   The native HIA selector picks B at tick 1.
3. B reaches actual CPL3 on its separate stack and derives its progress
   marker from a checked stack canary and its restored register state.
   The second acknowledged IRQ0 observes B's distinct user frame and
   the native selector picks A at tick 2.
4. Restore A's captured frame and integer context. A observes its own
   stack canary and the RAX and R12 register values and reaches the completion trap with exactly
   one entry, proving that restart did not substitute for resume.

The existing initial-user IRET predicate intentionally excludes the x86
resume flag (RF). QEMU can set RF in the CPU-pushed CPL3 frame. Only for
the saved A frame after the second authenticated fixture IRQ, the bridge
omits RF from the *policy input*, not from the frame copied to IRETQ.
Constructed initial A and B frames receive no exemption; the original
native policy is unchanged.

The harness requires one exact serial marker together with the corresponding
QEMU exit status. Each motherboard boots four separately built negative
images: premature selection by a mutated native HIA selector, lost saved
R12, a freshly started A instead of resume, and a reserved RFLAGS bit
rejected by the native policy before B's IRET. The test does not establish
SMP or generalized preemption, untrusted input frames, arbitrary register
patterns, SIMD/FPU/base
register context, distinct process address spaces, production interrupt
routing, or Linux parity. No acceptance gate is promoted.
