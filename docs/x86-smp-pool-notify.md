# A peer notification before the first task instruction

This [four-CPU campaign](../tests/test_x86_smp_pool_notify.py) exercises
[HIA subscription and notification](x86-pool-notify-v1.md) with real
cooperative task stacks. The CPUs form two fixed pairs, alternating
controller and peer roles every round. Each pair reuses one slot
across 24 task lifetimes.

In the early case the [owner controller](../tests/fixtures/x86_pool_notify/notify.inc.c)
first dispatches a ticket, then subscribes to one of two classes
before entering the task. The peer signals between two barriers that
precede the first switch. The task itself reads the ready word on its
stack and must observe the pending bit and the original generation.
After the first yield the controller checks that the same notification
remains pending even after an invalid previous SP is refused. Only a
successful park with the actual suspended SP consumes that event.

The late case parks first. Dispatch must refuse until the paired
controller signals the parked generation. The concurrent case launches
the owner park and peer signal between the same two barriers. Both
operations return to the controllers before the next task dispatch.
The model checks the return status against both observed ready words,
allowing only legal orderings of notification and park.

## Observations

Six fresh PC and Q35 boots exercised 96 notifications before entry,
96 after parking and 96 concurrent attempts. In the concurrent
trials the peer queued 88 events and delivered eight to an already
parked slot. The peer's two observations never straddled the
owner's park in this run. The relative timing is variable.
The experiment recorded 288 complete lifetimes, 1,152 switches and
276 prior-lifetime release refusals. Sampled task depths were 424,
616, 808 and 1,000 bytes, leaving at least 15,256 bytes above the low
canary at each suspension.

The verifier rebuilds the native objects and checks the complete
capture including the task-side read, peer observations, final pool,
register values and guard bytes. It rejected 25,455 modified captures,
including wrong event classes and impossible delivery states.

~~~sh
function check_pool_notify_guest() {
    python3 -IB tests/test_x86_smp_pool_notify.py --compiler "$K" \
        --switch-object "$SWITCH" --qemu "$QEMU" "$@"
}
check_pool_notify_guest --output build/event-fresh
check_pool_notify_guest --output build/event-fresh --replay --pack build/event-pack
check_pool_notify_guest --output validation/x86-smp-pool-notify-20261226 --replay
~~~

These tests use a single event per registered generation with a
trusted peer, explicit subscription and interrupts disabled. Events
preceding subscription still need a condition check. The campaign
does not cover device delivery, preemptive scheduling or cancellation.
