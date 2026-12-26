# HIA delivery on the selected timer tick

A timer controller can now signal a pending wait during its interrupt
callback. The [operation](../src/x86_pool_signal_at_v1.inc.hepta)
takes the [paired sender arguments](x86-smp-pool-signal-waiter.md)
and a 64-bit target tick. It validates the sender, ticket and stack
witness before accessing the associated pair clock. Only equality
permits the underlying sender to attempt the credit. This equality
test also works at tick zero after wrap.

The controller is the single writer of its pair clock. Its interrupt
gate keeps that clock stable between the check and the credit operation.
The helper does not make those two independent words one atomic
transaction. An arbitrary concurrent clock writer would violate this
calling contract.

## Interrupt ordering

The [composer](../tools/compose_x86_pool_signal_at.py) keeps the LAPIC
and mailbox paths. After checking the device state and advancing the
pair clock, the BSP and AP3 callbacks call the
[HIA stimulus](../tests/fixtures/x86_pool_signal_at/stimulus.inc.hepta)
before scanning their respective queues. Each controller has a private
region of 24 stimulus records. The worker and controller observers
cannot invoke the sender directly. The HIA stimulus uses the pending
slot A ticket and pre-arm clock recorded after the suspension barrier.
It fixes the following test cases.

| Phase | Wait on A | Delivery tick relative to arm | Deadline relative to arm |
| --- | --- | ---: | ---: |
| 0 | No signal | — | — |
| 1 | Second | 1 | 3 |
| 2 | First | 2 | 2 |
| 3 | First | 1 | 3 |

In phase 2 the first callback must return zero from the signal operation
and record its own tick and frame pointer. The second callback posts the
credit at the deadline. All successful callbacks record the selected
tick, saved frame pointer, deadline, sender and ticket and must refuse
a duplicate. The verifier derives the expected frame addresses from the
QEMU interrupt log and the compiled stack layout.

Both tasks are eligible at that second tick. The cyclic scan may first
select the other task, leaving A's credit for the next interrupt. A
must still wake for the completion, exactly once. The verifier checks
both the timer result and the corresponding saved frame record, then
checks the directed IPI, receipt, stack claim and release.

## Evidence and bounds

The [host checks](../tests/test_x86_pool_signal_at.py) verified 199
claims, 4,130 unchanged refusals, 70 successful credit versus deadline
ties with eight competing senders and 62 concurrent sender versus
scanner races. A run exercised both race orders. The order is free to
vary. The test also used exact, earlier, later and half-range shifted
tick arguments across wraparound.

Three PC and three Q35 MTTCG boots of the
[guest suite](../tests/test_x86_smp_pool_signal_at.py) recorded 402
local timer deliveries, 288 IPIs, 864 switches and 144 releases.
54 completions and 234 timeouts won. Of 18 exact-deadline credits, five
remained held for the following scan. The suite verified 18 early
refusals, 54 duplicate refusals and 68,280 modified observation or log
refusals. Raw and packed replay each verified all six boots.

The interrupted stack depth is 2,160 bytes. The 15,992-byte callback
bound and 160-byte interrupt frame bring the total to 18,312 bytes.
47,096 bytes remain above the controller guard. The deepest observed
task suspension leaves 15,288 bytes. This profile uses a synthetic
signal schedule with real LAPIC interrupts and IPIs. It covers fixed
CPU pairings, bounded windows and cooperative work outside IRQ context.

~~~sh
python3 -IB tests/test_x86_pool_signal_at.py --compiler "$K"
function verify_timed_signal() {
    python3 -IB tests/test_x86_smp_pool_signal_at.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" "$@"
}
verify_timed_signal --output build/timed-signal
verify_timed_signal --output build/timed-signal --replay --pack build/timed-signal-archive
verify_timed_signal --output validation/x86-smp-pool-signal-at-20261226 --replay
~~~
