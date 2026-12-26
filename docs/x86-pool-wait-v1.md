# Exact-generation sleep and peer wake

The [HIA wait fragment](../src/x86_pool_wait_v1.inc.hepta) adds
a class-specific sleep to the [pool dispatch](x86-pool-dispatch-v1.md)
lifecycle. The [composer](../tools/compose_x86_pool_wait.py) shares the
original stack and pool validation, suspended SP update and ready
release code. No stack ownership or reclamation layout changes.

## Calling sequence

Each operation has six unsigned 64-bit arguments. The first four
are pool address, byte length, calling CPU and reservation lease.
The owner runs f0 and f1 on its controller stack. The peer on CPU
owner XOR 1 runs f2. Only these two controllers may access the wait
during this sequence.

| Export | Fifth argument | Sixth argument | Successful return |
| --- | --- | --- | --- |
| f0 | Held ticket | Pointer to three consecutive controller-local words | Ticket tagged with wait class |
| f1 | Held ticket | Live controller-local witness | Next expected ticket |
| f2 | Exact tagged ticket from f0 | Live peer-local witness | Next expected ticket |

After returning from the task, place its incoming SP, its new suspended
SP and class 1 or 2 in the record. Preparation validates the exact owned
generation, saves the SP, advances the table generation and sets the
class on the held ready word. Only then may the caller publish the
tagged ticket to the peer. A caller managing an external condition
must handle events before publication, for example by rechecking
that condition after arming the wait.

The owner's f1 drops the CPU tag while preserving any outstanding
wait. The peer's f2 requires the exact lease, generation, slot,
owner and class. It atomically clears only the expected held or
parked ready word. If the owner released first, the peer compares
against the same generation without its CPU tag. If the peer signalled
first, the existing release operation recognizes the cleared wait
and returns the task to the runnable state. A stale signal cannot
clear a later generation's wait.

Both operations return the same future ticket on success. It identifies
the next dispatch. That dispatch requires the slot to be runnable,
so it cannot succeed before both wake and commit. The controller must
retain the lease until both operations complete. The original dispatch
and retirement operations apply again after resumption. Zero indicates
refusal. Quarantine on an all-ones conflict return.

## Host validation

~~~sh
python3 -IB tools/compose_x86_pool_wait.py > build/pool-wait.hepta
"$K" < build/pool-wait.hepta > build/pool-wait.o
python3 -IB tests/test_x86_pool_wait.py --compiler "$K"
~~~

The [host tests](../tests/test_x86_pool_wait.py) ran 385 resumptions
over 33 lifetimes. They exercised 129 wake-first sequences, 128
commit-first sequences and 128 pairs of concurrent native calls
launched from a common barrier. Scheduling within each pair varies.
There were 563 comparisons to the existing individual native operations
and 5,737 full-allocation refusal checks. Cases include stale signals
from previous waits, invalid classes, duplicate wake or release,
premature resumption, partial records, peer mismatches and exhaustion
at the final generation.

The host checks use numeric stack metadata. This protocol supplies
a two-controller rendezvous after explicit preparation. It assumes
trusted controller identities and does not implement external event
queues, timers, cancellation or Linux signal semantics.
