# HIA lifecycle for one reserved stack

The [dispatch fragment](../src/x86_pool_dispatch_v1.inc.hepta) joins
the [stack pool](x86-stack-pool-v1.md), ready set, stack selector and
suspended SP update. The [composer](../tools/compose_x86_pool_dispatch.py)
renumbers complete existing HIA functions and their direct calls.
The compiled object exports three operations. Reservation, activation,
peer acknowledgement, final reclaim and cancellation continue to use
the original pool object.

## ABI

Each call takes six unsigned 64-bit arguments. The first five are the
pool address, byte length, CPU number, original reservation lease and
exact expected ticket. The final argument is a controller-local address.

| Export | Last argument | Operation | Result |
| --- | --- | --- | --- |
| f0 | Address of a live word | Claim the exact idle generation, select the stack and charge its CPU peak | Incoming SP |
| f1 | Address of two consecutive live words | Save the suspended SP and release the held ticket as runnable | Next expected ticket |
| f2 | Address of a live word | Retire the held ticket and acknowledge on the owner controller | Final ticket |

The first expected ticket equals the lease. After f0 succeeds, switch
to its returned SP. Only after returning to the controller, call f1
or f2. For f1 place the SP returned by f0 in the first word and the
new suspended SP in the second. Both words must be eight-byte aligned
on this controller stack. The new SP must have bias 8 modulo 16, leave
the low 128 bytes untouched and admit a full 56-byte inactive frame.
A successful f1 result supplies the next f0 ticket. If the generation
limit prevents f1, f2 can still retire that ticket. Following f2 the
peer can confirm and scrub using the original lease and final ticket.

The three calls check the active reservation, exact slot, generation
and owner, empty receipt, physical stack bounds, frame geometry,
sampled peak and absence of unrelated ready or task rows. Zero means
a precondition failed. All ones signals a conflict during commit.
Quarantine that slot. Each active slot has exactly one controller and
no asynchronous writers. The caller must supply genuine stack-local
arguments and wait for the switch to return before recording a yield
or retirement. The operation sequence has multiple native writes.
It requires exclusive slot access during that sequence.

## Host evidence

~~~sh
python3 -IB tools/compose_x86_pool_dispatch.py > build/dispatch.hepta
"$K" < build/dispatch.hepta > build/dispatch.o
python3 -IB tests/test_x86_pool_dispatch.py --compiler "$K"
~~~

The [test](../tests/test_x86_pool_dispatch.py) ran 302 dispatches,
213 suspensions and 89 retirements, including all 64 CPU and slot
indices, one through eight claims per lifetime, near-limit final
retirement and permanent generation exhaustion. For 220 operations
it ran the original calls and the new composition from the same memory
snapshot at identical addresses. Return values and every allocation
byte agreed. Another 3,927 refused operations preserved all memory,
including the controller-local request. These cover stale generations,
wrong owners, unrelated rows, malformed peaks, unaligned and truncated
records, incorrect saved SPs and attempts after retirement or reclaim.

The host suite uses synthetic addresses in a mapped test allocation.
It provides no guest execution or IRQ coverage.
