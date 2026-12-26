# One-shot HIA stack delivery after interrupt return

This profile removes the observer log from the resume decision in
the [rearming dual queue](x86-smp-pool-queue-rearm.md). The AP receives
the ticket and writable stack handoff through HIA. It still checks
the IRQ observations against both results. The six-register switch
observer and the actual HIA switch primitive remain unchanged.

## Publication, claim and retirement

The [AP callback](../src/x86_pool_return_irq_v1.inc.hepta) dispatches
the ready generation as before. It calls the [HIA publication operation](../src/x86_pool_return_claim_v1.inc.hepta)
and leaves the delivery lane occupied across interrupt return.
The worker controller has two exported operations.

| Operation | Arguments | Result |
| --- | --- | --- |
| pending_ticket | pool, bytes, CPU, stack witness | Original wait ticket with a published receipt |
| claim_return | pool, bytes, CPU, wait ticket, stack witness | Validated suspended SP, exactly once |

A zero result means refusal. The all-ones result after a failed commit
is an invariant failure and requires stopping the caller. The controller
object exposes no operation to issue its own receipt.

The mailbox lane holds the resolved ticket OR 2 and the task history
holds the pending ticket OR 1. Two previously unused task-slot words
hold the delivery receipt and saved pointer at byte offsets 32 and 40.
Publication and consumption both use the exact ticket OR 8 as a transient
exclusive tag. Publication starts with both words empty. The AP verifies
the SP against the selected stack row before storing it and publishing
the receipt as the ticket OR 2.

The returning controller checks the matching lease, completion epoch,
last waiter, empty deadline registration, active ready generation and
stack row. It inspects the stack with accounting disabled. It reserves
the receipt and compares the exact SP under the reservation. A mismatch
restores the previous tag. Successful consumption clears the saved SP,
acknowledges the mailbox and clears the receipt. An old or duplicate
ticket cannot claim the next delivery.

The [delivery guard](../src/x86_pool_delivery_clear_v1.inc.hepta) is
part of both the controller dispatch and the stack pool programs in
this profile. The original generic retirement API assumed the caller
had already consumed a selection. The new guard checks all four waiter,
deadline, receipt and pointer words before controller dispatch, suspend,
retirement, peer confirmation or release. A resumed generation must
also have the immediately preceding ticket's acknowledged history.
This blocks an early retirement even between AP dispatch and receipt
publication. The AP's internal dispatch remains the operation authorized
to claim the ready ticket during that interval.

The [composer](../tools/compose_x86_pool_return_claim.py) produces
the IRQ, controller, pool, dispatch and native-test programs. Keep
these programs together. The existing standalone pool and dispatch
sources retain their earlier contract.

## Evidence

The [native harness](../tests/test_x86_pool_return_claim.py) exercised
18 lifetimes and 36 eight-thread races. Each publication race and each
claim race had exactly one winner. Full allocation comparisons matched
the expected receipt changes and the reference mailbox acknowledgement.
All 900 explicit rejected operations preserved the complete allocation,
including modified but aligned SPs, stale histories, early retirement,
peer acknowledgement with a pending receipt and attempted release
with retained state.

The [guest verifier](../tests/test_x86_smp_pool_return_claim.py) uses
the [controller observer](../tests/fixtures/x86_pool_claim_return/claim.inc.c)
on AP1 and AP2. Six new PC and Q35 MTTCG boots recorded 288 successful
post-interrupt claims, 288 early retirement refusals and 288 refusals
each for stale tickets, future tickets, wrong stack witnesses and duplicate
claims. There were 468 timer deliveries, 180 rearms, 288 IPIs, 1,152
switches and 288 confirmed releases. Raw and packed replay passed,
including 67,382 modified capture or log refusals. These include
coordinated mutations of the IRQ result, stored SP and claimed SP.

| Path | Bound in bytes | Bytes left above guard |
| --- | ---: | ---: |
| Worker submission | 13,928 | 51,480 |
| CPU 0 and AP3 IRQ | 17,096 | 48,312 |
| AP1 and AP2 IRQ | 17,080 | 48,328 |
| Worker post-IRQ query and claim | 8,472 | 56,936 |
| Worker early retirement probe | 7,992 | 57,416 |
| Deepest observed task suspension | 1,000 | 15,256 |

The controller still drives the cooperative switch. Publication and
consumption are ordered by interrupt return on the same CPU. The host
races exercise each operation separately. The profile excludes nested
IRQs, concurrent release during claim and migration of a live task.

## Reproduction

~~~sh
python3 -IB tests/test_x86_pool_return_claim.py --compiler "$K"
function check_pool_return_claim() {
    python3 -IB tests/test_x86_smp_pool_return_claim.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_return_claim --output build/pool-claim-fresh
check_pool_return_claim --output build/pool-claim-fresh --replay --pack build/pool-claim-pack
check_pool_return_claim --output validation/x86-smp-pool-return-claim-20261226 --replay
~~~

### Observed polling bound

An independent cold Q35 run exhausted the AP polling limit before
the first IPI. Both waiters failed before receipt consumption. That
run remains rejected. A separate complete PC/Q35 run and the archived
campaign passed the same checker. The fixed polling budget is a
liveness limitation when the host is contended.
