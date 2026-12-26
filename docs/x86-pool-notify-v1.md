# Retaining a notification across a task yield

The [HIA notification object](../src/x86_pool_notify_v1.inc.hepta)
supports an event arriving after subscription but before the task
starts or suspends. It uses the existing pool's generation-tagged
ready word. No external mailbox or separate cleanup step is required.
A controller may expose the subscription to its paired CPU as soon
as the initial dispatch succeeds.

## ABI

Every call accepts six unsigned 64-bit arguments. The first four
are pool address, byte length, calling CPU and original lease.
Let K be the exact dispatched ticket. The owner selects class 1
or 2. The paired controller is the owner's CPU number XOR 1.

| Export | Caller | Fifth argument | Sixth argument | Successful return |
| --- | --- | --- | --- | --- |
| f0 | Owner | K with its class in the low byte | Controller-local witness | Exact subscription S |
| f1 | Peer | S | Peer-local witness | 1 if queued, 2 if delivered to a parked slot |
| f2 | Owner | K | Controller-local record of incoming SP, suspended SP and class | Next dispatch ticket |

Subscription atomically replaces K with S, which uses bit 2 or 3
for the event class. The peer can then queue one notification by
setting bit 4 on S. If this precedes the owner's suspend operation,
the ready word remains owned until the owner's actual stack has been
saved. Before suspension, duplicate signals and an incorrect saved
SP preserve the pending notification.

After the task yields, f2 advances the saved SP and table generation.
The owner then atomically attempts to park S by removing its CPU tag
and setting bit 5. If an event was already pending, the owner consumes
it and publishes the idle ready word directly. If parking came first,
the peer compares against the exact parked generation and class and
publishes that same idle word. Both orders yield the same stack and
ready state for the next dispatch. The low two bits remain clear so
the plain ready-set wake operation cannot consume these notifications.

Zero indicates refusal. Quarantine on an all-ones commit conflict.
The owner must complete an armed subscription through f2 and obtain
one matching peer signal before resuming. Use only these operations
while subscribed. Retire after resumption with the existing dispatch
object. Events that precede subscription still require an external
condition check or queue. This single-event protocol has no timeout,
withdrawal, signal delivery or fairness policy.

## Validation

~~~sh
python3 -IB tools/compose_x86_pool_notify.py > build/pool-notify.hepta
"$K" < build/pool-notify.hepta > build/pool-notify.o
python3 -IB tests/test_x86_pool_notify.py --compiler "$K"
~~~

The [native tests](../tests/test_x86_pool_notify.py) exercised
33 lifetimes with 129 early notifications, 128 parked notifications
and 128 races from a two-thread barrier. All 385 final transitions
matched the full allocation produced by an independently executed
ordinary runnable yield. Another 6,141 refused operations preserved
the complete allocation. They included malformed record extents,
stale events, blocked dispatch, duplicate signals, a pending event
with the wrong SP and the maximum generation. These tests use a
synthetic controller stack and numeric task frame addresses.
