# BSP IRQ0 wake of a suspended AP task

The [four-CPU guest](../tests/test_x86_smp_pool_irq.py) dispatches
one task on AP 1 and one on AP 2. Both yield through nested calls and
park until a shared deadline. Only the bootstrap processor (BSP, CPU
0) installs the IDT and enables external interrupts. Its [HIA IRQ0
callback](../src/x86_pool_irq_v1.inc.hepta) resolves AP 1's parked
ticket inside the interrupt. AP 3 resolves AP 2's timer independently
against the same clock. Each AP task resumes on its original CPU at
the selected suspended SP.

## Controller and callback

The [composer](../tools/compose_x86_pool_irq.py) binds the existing
[completion arbiter](x86-pool-completion-v1.md) directly to the
BSP callback and exports the controller, callback and four pool
operations. The vector uses the verified
[integer IRQ gate](x86-irqclock.md). The shared SMP bootstrap and
switch primitive are unchanged.

1. The [observer](../tests/fixtures/x86_pool_irq/irq.inc.c) opens
   a fresh completion epoch for each slot. AP 1 preposts a completion
   on alternating rounds. Both owners arm one-tick deadlines and
   confirm that immediate resumption fails.
2. Once all four controllers reach the barrier, the BSP validates BSP
   status in IA32_APIC_BASE, the fixed memory layout, addresses and
   IF state. It installs or checks the existing vector 32 descriptor,
   loads GS and the IDT, remaps the PIC, programs channel 0 in mode 2
   with divisor 1,193, unmasks IRQ0 and enters a bounded idle loop.
3. The gate saves all integer registers. The HIA callback checks
   that IF is clear, the PIC ISR identifies IRQ0, the BSP bit is set,
   the local APIC ID is zero and the frame is on the CPU 0 controller
   stack. It advances the shared clock once and calls the same arbiter
   as the timed completion guest. Only the exact first-slot AP 1
   ticket can win.
4. The callback records the ticket, outcome, frame address, interrupted
   instruction and stack pointers, saved flags, APIC base and ISR.
   It masks IRQ0 and issues EOI before publishing the completed round.
   The gate restores the same frame. The BSP leaves the idle loop with
   IF clear and verifies that a second resolution refuses.
5. AP 3 retries the bounded HIA resolver for AP 2. It can succeed only
   once the BSP interrupt has advanced the clock. The controllers
   synchronize before resumption, retirement, acknowledgement and
   reclamation. AP 3 receives no timer interrupt.

## Evidence

Six fresh PC and Q35 MTTCG boots delivered 144 IRQ0 interrupts.
The BSP callback woke AP 1 directly 144 times. AP 3 used the shared
clock to wake AP 2 another 144 times. There were 72 completion wins,
216 timeouts, 1,152 actual task switches and 288 retirements and
releases. RF was present in all 144 captured hardware frames.
Both uncompressed and packed replay passed. Verification rejected
50,920 changed captures or logs across the two boards.

Each QEMU interrupt log is kept with the corresponding 203,584-byte
capture. Verification checks every numbered vector 32 delivery,
supervisor mode, IF, GS base, IDTR, CR3, stack, exact instruction
boundary in the linked idle loop and the frame values reported by the
guest. The saved flags can include RF as permitted by the pinned gate.
Both the full pool and register observations must also match the
independent model. Replay checks the archive lengths and tail,
rebuilds all images and compares the canonical summary.

The BSP's interrupted RSP is 2,992 bytes below the controller stack
top. The interrupt frame adds 160 bytes. The verifier follows the
native callback's direct calls and budgets 9,848 more bytes, including
return addresses, saved frame pointers and transient flags pushes.
The combined bound of 13,000 bytes leaves 52,408 bytes above the
128-byte canary in the 64 KiB BSP stack. Sampled AP task suspension
depths reached 1,000 bytes, leaving 15,256 bytes above their canaries.

An earlier pilot with a separate C clock-poll loop on AP 3 reached its
poll limit before the first IRQ updated the clock. Its capture failed
and is excluded. The current controller instead invokes the HIA
resolver directly up to 262,144 times. Exhaustion remains a failure.

## Reproduction

~~~sh
function check_pool_irq_guest() {
    python3 -IB tests/test_x86_smp_pool_irq.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_irq_guest --output build/irq-pool-fresh
check_pool_irq_guest --output build/irq-pool-fresh --replay --pack build/irq-pool-pack
check_pool_irq_guest --output validation/x86-smp-pool-irq-20261226 --replay
~~~

The interrupt arrives on a fixed supervisor idle stack. This tests
remote wake with cooperative resumption after a barrier. It leaves
cross-CPU interrupt routing to APs, nested interrupts, asynchronous
preemption of pool tasks and user-mode IRQ behavior unqualified.
