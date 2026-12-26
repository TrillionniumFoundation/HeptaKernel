# Two suspended kernel tasks on one AP

The [guest verifier](../tests/test_x86_smp_pool_queue.py) combines the
[HIA wait queue](x86-pool-wait-queue.md) with a
[timer and IPI callback](../src/x86_pool_queue_irq_v1.inc.hepta).
All four CPUs take part in admission and synchronization. CPU 0 handles
the local timer. CPU 1 initially runs each of two different task stacks
until it yields. CPUs 2 and 3 stay outside interrupt handling in this
profile.

Before the first shot the [observer](../tests/fixtures/x86_pool_queue/observe.inc.c)
records both pending tickets and both blocked ready words. The timer
callback scans from the previous winner and resolves one eligible task.
A directed IPI calls the CPU 1 selector and commits the acknowledgement.
After interrupt return the observer uses the selected ticket and SP
to enter the task through the existing HIA switch primitive. The task's
locals, saved register frame and live callee-saved values must survive
the other task's execution. CPU 0 releases both stacks after retirement
and peer confirmation. Each CPU reports its own controller guard.

Deadlines in the two slots cycle through (2, 1), (1, 1), (1, 2) and
(1, 1) ticks. The second pattern includes a credit on slot 1. Both
tasks are eligible in each tied pattern. The verifier derives the next
winner from that sequence and the previous cursor, checks every word of
each 203,584-byte report and binds the timer and IPI records to the
interrupted CPU, descriptor table, stack, PC and saved flags in the
QEMU log. The image supplies an eligible task on each shot. Empty
scans and concurrent scanner attempts are tested on the host.

## Results

Three fresh PC and three fresh Q35 MTTCG boots produced 72 pairs of
simultaneously parked tasks. There were 36 first shots with two eligible
tasks and 36 that skipped an earlier pending slot. The 144 timer
interrupts led to 144 IPIs, 18 completion wins, 126 timeout wins, 576
switches and 144 confirmed releases. Both raw and packed replay verified
all six runs. Two mutation suites rejected 50,954 altered captures or
interrupt logs, including reordered deliveries.

A pilot showed 48 local-address differences against the earlier
three-visit model. The linked two-visit task has a 112-byte frame and
places the three-word local array at its frame base. Disassembly and
the saved pilot confirmed that layout before collecting these six boots.

| Path | Bound in bytes | Bytes left above guard |
| --- | ---: | ---: |
| CPU 1 submission | 13,928 | 51,480 |
| CPU 0 and CPU 1 IRQ | 16,824 | 48,584 |
| Deepest sampled task suspension | 1,000 | 15,256 |

Controller bounds include the actual C frames and reachable direct HIA
call paths. The IRQ bound includes the 160-byte interrupted frame.
Suspension samples were 424, 616, 808 and 1,000 bytes. The guest keeps
fixed CPU ownership and cooperative returns. General scheduling,
running-task preemption and dynamic CPU migration remain open.

## Reproduction

~~~sh
function check_pool_queue() {
    python3 -IB tests/test_x86_smp_pool_queue.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_queue --output build/pool-queue-fresh
check_pool_queue --output build/pool-queue-fresh --replay --pack build/pool-queue-pack
check_pool_queue --output validation/x86-smp-pool-queue-20261226 --replay
~~~
