# One outcome for a completion and its timer

The [HIA arbiter](../src/x86_pool_completion_v1.inc.hepta) binds
a [counted completion](x86-counted-completion-v1.md) to a
[pool deadline](x86-pool-deadline-v1.md). It uses a 2,048-byte
completion table at byte offset 1,024 in the existing pool header.
The clock remains at header word 2. Each completion epoch equals
the first generation of its active reservation. Fresh reservations
initialize their own row and discard residual credits from the
previous lifetime.

The [composer](../tools/compose_x86_pool_completion.py) includes the
existing deadline arm, wait and wake, stack update and counted
completion helpers. The timer-only fire function is excluded from
this object. Only the arbiter may service an armed slot.

## API and ordering

The first four unsigned 64-bit arguments of every operation are pool
address, byte length, CPU and reservation lease.

| Export | Remaining arguments | Successful result |
| --- | --- | --- |
| f0 | Owner witness | Fresh completion epoch |
| f1 | Ticket, owner record | Future ticket after parking |
| f2 | Ticket, peer witness | Original ticket with bit 0 for completion or bit 1 for timeout |
| f3 | 1 or 4,294,967,295, producer witness | 1 or registered ticket on first notification |

Open a fresh active lease once with f0. A producer can then submit
credits even before registration. After the task returns, the owner
calls f1 with the same four words as deadline arm. While holding the
completion row lock, HIA parks the task and records its exact ticket.
The lock prevents a signal from slipping between the two operations.

The paired CPU calls f2. It checks the lease, parked ready word,
armed timer and pending ticket. Under the same lock, a credit takes
priority even if the deadline has passed. Without a credit, the clock
must have reached the deadline. The winner clears the timer and waiter,
records the finished ticket, consumes one finite credit if applicable
and authorizes one wake. Later calls cannot claim the same ticket.
A completion posted after timeout remains a credit with no wake
attached. The persistent all-complete count is preserved.

The active lease must be retained until publishing the wake and
quiescing producers. A zero result includes a busy row, invalid
request, stale operation or no current winner. Retry a contended
valid operation explicitly. All ones indicates a conflict during
commit and requires quarantine.

## Host tests

~~~sh
python3 -IB tests/test_x86_pool_completion.py --compiler "$K"
~~~

The [native tests](../tests/test_x86_pool_completion.py) completed
224 lifetimes with 64 concurrent posting and resolution attempts
and 3,070 unchanged refusals. They cover preposted and persistent
credits, a credit at the deadline, a post after timeout, stale
producers, duplicate resolution, exact resumption, retirement and
reuse. Concurrency can change the distribution between completion
and timeout. Clock and stack values in the host test are synthetic.
