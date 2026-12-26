# Cross-CPU completion competing with an armed deadline

The [four-CPU guest](../tests/test_x86_smp_pool_irq_complete.py)
extends the [two-wait task](x86-smp-pool-resubmit.md). Once per live
lease, AP 3 posts a counted completion for AP 1 from its own local
timer interrupt. At the same time the BSP services AP 1's one-tick
deadline. Delivery remains cooperative after the receiving AP's IPI
callback has selected its suspended stack.

## Arbitration

The [HIA producer](../src/x86_pool_irq_complete_v1.inc.hepta) runs on
the first AP 3 timer delivery of the chosen wait. It reads the other
slot's active lease and checks the tag, task ID and CPU 1 ownership.
The [composer](../tools/compose_x86_pool_irq_complete.py) imports the
actual completion-post operation and its direct callees. AP 3 posts
once for the live completion epoch and records the result. The BSP
uses the existing resolver. Posting and resolving retry transient
refusals at most 4,096 times. Exhaustion fails the run.

| Order at the completion cell | AP 3 post result | BSP outcome | Remaining credit |
| --- | --- | --- | ---: |
| Producer first | Registered wait ticket | Completion | 0 |
| Resolver first | 1 | Timeout | 1 |

Half the leases exercise this race on their first wait. A late credit
must survive the first timeout and be consumed exactly once on the
second wait, with the original completion epoch. A first-wait completion
leaves the second wait to time out. For the other leases, the first
wait uses a preposted credit and the cross-CPU race occurs on the
second wait. Any unconsumed credit belongs to that ending epoch. Opening
a new epoch resets it. The [observer](../tests/fixtures/x86_pool_irq_complete/timer.inc.c)
checks before each submission and again after both timer handlers finish.

## Evidence

Three cold PC and three cold Q35 boots recorded 72 cross-CPU posts.
31 won the current wait and 41 arrived after timeout. Of the late
credits, 21 were consumed on the next wait and 20 remained at the end
of their lease. Across all tasks the run had 88 completion wins, 200
timeouts, 432 local timer interrupts, 144 rearms, 288 IPIs, 864 context
switches and 144 terminal releases. Both replay forms passed. The
verifier rejected 51,042 altered observations and logs.

The verifier models the sender receipt, resolver result, remaining
credit and next wait together. Timer entry alone leaves the winner
undetermined. An IPI proves its sender's callback already performed
the corresponding operation. The QEMU order fixed the winner in 35
of the 72 races. In the others the verifier accepts either consistent
outcome. Mutations include reversed receipts, contradictory resolver
outcomes, forged residual counts and missing or duplicated carry.
The campaign requires both winners and late credits in both wait
positions.

The largest bounded interrupt path used 14,744 bytes, leaving 50,664
above the controller canary. The largest submission bound was 14,072.
Task suspensions reached 1,016 bytes below the stack top, leaving
15,240 bytes above the task guard.

## Reproduction

~~~sh
function check_irq_completion() {
    python3 -IB tests/test_x86_smp_pool_irq_complete.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_irq_completion --output build/irq-complete-fresh
check_irq_completion --output build/irq-complete-fresh --replay --pack build/irq-complete-pack
check_irq_completion --output validation/x86-smp-pool-irq-complete-20261226 --replay
~~~

This is a controlled two-slot workload with paired timer CPUs and one
producer. The producer and consumer synchronize separately from the
owner using the existing round barrier. General task placement, unbounded
wait queues, nested interrupts and interruption of running tasks remain open.
