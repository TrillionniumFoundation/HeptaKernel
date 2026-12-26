# Interrupt dispatch from posted task tickets

This [guest](../tests/test_x86_smp_pool_mailbox.py) extends the
[directed IPI guest](x86-smp-pool-ipi.md) with a
[reschedule mailbox](x86-reschedule-mailbox-v1.md). AP 1 and AP 2
exchange their slot assignments after each retirement. The interrupted
CPUs read the actual tickets posted at suspension. The clock count
bounds delivery and does not calculate the task ID or lease.

## One round

1. AP 1 and AP 2 each park a task with a one-tick deadline. The
   [observer](../tests/fixtures/x86_pool_mailbox/mailbox.inc.c)
   calls the HIA posting operation with the owner's lease. It tests
   wrong-CPU and duplicate posts and premature commits. Each peer
   independently observes the pending ticket before enabling its IRQ.
2. The [BSP callback](../src/x86_pool_mailbox_bsp_v1.inc.hepta)
   reads AP 1's pending ticket, performs completion-versus-timeout
   arbitration and promotes that ticket to resolved. It acknowledges
   the PIC before sending a directed IPI to AP 1.
3. [AP 1](../src/x86_pool_mailbox_ap_v1.inc.hepta) reads its resolved
   ticket and claims the resumed generation through the pool dispatcher.
   The callback records the selected stack address before acknowledging
   the request. It then acknowledges its local APIC and signals AP 3.
4. AP 3 resolves AP 2's pending ticket by the same clock and promotes
   it before sending the last IPI. AP 2 selects its own resumed task.
   Neither receiving AP derives the ticket from its CPU number.
5. After the idle frames return, controllers verify cleared lanes and
   acknowledged slots. Duplicate commits, reposts and older generations
   must fail. The switch primitive resumes each task at the exact SP
   recorded by its IPI callback. Retirement and stack release require
   the existing owner and peer acknowledgements.

The [composer](../tools/compose_x86_pool_mailbox.py) imports only the
mailbox reader, commit and their two validators into each interrupt
program. The owner posts through the separate host-tested object. The
table occupies the previously unused 1,024 bytes at 0x400c00 between
the BSP IDT and the first interrupt record. Execution uses the same
pinned gate, switch primitive and SMP bootstrap as the prior guest.

## Results

Six fresh PC and Q35 MTTCG boots completed 288 mailbox requests. They
recorded 276 slot owner changes between lifetimes, 144 IRQ0s, 432 IPIs,
288 callback stack selections, 1,152 switches, 72 completion wins,
216 timeouts and 288 releases. The verifier reconstructs each slot
rotation and ticket, all guard and sentinel values, and the complete
mailbox after the last release. It matches every interrupt to the idle
instruction, stack, vector and per-CPU descriptor log. Both raw and
packed replays passed, including 50,932 negative capture and log checks.

| CPU | Idle depth | HIA callback bound | Total with 160-byte frame | Bytes above 128-byte canary |
| --- | ---: | ---: | ---: | ---: |
| BSP | 2,976 | 10,120 | 13,256 | 52,152 |
| AP 1 | 1,744 | 11,240 | 13,144 | 52,264 |
| AP 2 | 1,744 | 11,240 | 13,144 | 52,264 |
| AP 3 | 1,536 | 11,240 | 12,936 | 52,472 |

Task suspension depths reached 1,000 bytes, leaving 15,256 bytes
above the task canary. Processor roles and interrupt routing remain
fixed. This demonstrates slot reassignment between lifetimes. Active
task migration, arbitrary peer routing, nested interrupts and preemption
of running tasks remain outside this test.

## Reproduction

~~~sh
function check_pool_mailbox_guest() {
    python3 -IB tests/test_x86_smp_pool_mailbox.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_mailbox_guest --output build/mailbox-pool-fresh
check_pool_mailbox_guest --output build/mailbox-pool-fresh --replay --pack build/mailbox-pool-pack
check_pool_mailbox_guest --output validation/x86-smp-pool-mailbox-20261226 --replay
~~~
