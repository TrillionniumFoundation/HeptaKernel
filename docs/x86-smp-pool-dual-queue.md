# Four live tasks on two interrupt-driven wait queues

The [dual queue guest](../tests/test_x86_smp_pool_dual_queue.py)
exercises the [same HIA scanner](x86-pool-wait-queue.md) concurrently.
AP1 and AP2 each make two reservations starting at slot 1 in the same
four-slot pool. The HIA allocator uses atomic compare-exchange to select
the winners. Both workers enter and suspend each of their two tasks.
Only then can the timers on CPU 0 and AP3 start. The
[round observer](../tests/fixtures/x86_smp_pool_dual/rounds.inc.c)
supplies the same controller barriers to all CPUs.

| Timer CPU | IPI receiver | Clock word | Cursor word | Delivery lane |
| --- | --- | ---: | ---: | ---: |
| 0 | 1 | 2 | 65 | 385 |
| 3 | 2 | 3 | 66 | 386 |

The [HIA interrupt roles](../src/x86_pool_dual_queue_v1.inc.hepta)
separate the two resolvers and two receivers. Each queue examines the
same history table and can resolve only its own worker's tickets. Both
resolvers advance their own cursors. Each sends a directed IPI after
an eligible task wins. The AP dispatch callback selects the SP and
acknowledges the lane. The observer resumes the indicated task on the
original stack. A final barrier waits for both resolver CPUs to confirm
retirement and scrub their workers' released stacks before the next
reservation race or the final snapshot.

The extra 65,536 bytes of pool snapshot shift the paging tables, CPU
stacks and live pool by one controller-stack span. The
[composer](../tools/compose_x86_pool_dual_queue.py) checks the reference
program digest, each address substitution count, and the identity of
the scanner and its dependencies. The linked image keeps the prior
bootstrap, switch primitive, IRQ entry and all four CPU-local gates.
The verifier checks the linked geometry and requires the new CR3 in
each QEMU delivery.

## Evidence

The independent model permits each worker's actual pair of winning
slot IDs in increasing order, with four different winners per cycle.
All generations, CPU tags, SPs, marker words, ready states, cursor
choices and final scrubbed slots are derived from those assignments.
The timer and IPI order may interleave across pairs. Each worker IPI
must follow its own timer interrupt and use its own descriptor and stack.
Each 269,120-byte guest report is checked in full.

Three PC and three Q35 MTTCG boots had 72 groups of four suspended
tasks. In all 72 groups, at least one worker won nonconsecutive IDs.
The captures contained 98 slot owner changes after release, 72 choices
between two eligible tasks, 43 skips of an earlier pending task and
269 positions assigned to another worker before the modeled winner.
The counts that depend on allocation races can vary on a fresh run.

There were 288 local timer interrupts and 288 directed IPIs, with 36
completion wins, 252 timeout wins, 1,152 actual switches and 288
confirmed releases. Raw and packed replay verified all six boots.
Two mutation suites rejected 67,358 modified captures or logs, including
duplicate, empty, reordered and cross-worker reservations.

| Path | Bound in bytes | Bytes left above guard |
| --- | ---: | ---: |
| AP1 and AP2 submission | 13,928 | 51,480 |
| CPU 0 and AP3 IRQ | 16,984 | 48,424 |
| AP1 and AP2 IRQ | 16,968 | 48,440 |
| Deepest observed task suspension | 1,000 | 15,256 |

Slots may change owners only after release. The test holds two fixed
timer/worker pairs with cooperative task returns. It leaves live task
migration, asynchronous preemption and general load balancing open.

## Reproduction

~~~sh
function check_pool_dual_queue() {
    python3 -IB tests/test_x86_smp_pool_dual_queue.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_dual_queue --output build/pool-dual-fresh
check_pool_dual_queue --output build/pool-dual-fresh --replay --pack build/pool-dual-pack
check_pool_dual_queue --output validation/x86-smp-pool-dual-queue-20261226 --replay
~~~
