# Counted HIA completion slots

The [native HIA module](../src/x86_counted_completion_v1.hepta)
implements a bounded, single-waiter subset of the behavior in
[Linux v7.3.4 completion.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/completion.c).
A completion posted before registration remains available. Ordinary
consumption decrements its count. A count of 4,294,967,295 persists
until reinitialization, corresponding to the all-complete state.

## Storage and operations

Provide a zeroed, eight-byte-aligned table of 2,048 bytes for 64
independent entries. Each entry holds four unsigned 64-bit words,
the epoch, count, outstanding ticket and last finished or cancelled
ticket. Bit 63 of the epoch is the transient lock. Callers may hold
no references across reinitialization. A fresh epoch cannot reuse
an exhausted epoch number.

Each operation takes table address, byte length, one-based slot ID
and expected epoch as its first four arguments. Arguments and
results are unsigned 64-bit values.

| Export | Additional arguments | Successful result |
| --- | --- | --- |
| f0 | None | New epoch, beginning at 1 from a zero entry |
| f1 | 1 to post once, 4,294,967,295 to complete all | 1 or the exact ticket requiring notification |
| f2 | None | 1 after taking one unreserved credit |
| f3 | Task ticket | 1 when consumed immediately, 2 when registered |
| f4 | Registered ticket, operation 1 to finish or 2 to withdraw | Operation number |
| f5 | None | Observed count |

The ticket uses the ready-set CPU, slot and generation encoding.
Its slot must match the completion slot. Each new registration in
one epoch must advance beyond the last finished generation. Only
the first transition from empty to nonempty can return a registered
ticket from f1. The caller is responsible for signalling that exact
task. Pending registration reserves credits until f4 finishes.
Withdrawal is possible only before a credit is available.

Acquisition is nonblocking. Zero indicates refusal, including busy
or stale entries, and is also the count for an empty entry. Retry
a valid contended producer operation explicitly. All ones signals
a conflicting write following acquisition and requires quarantine.
Reinitialization is refused while a waiter is registered. The trusted
caller must ensure old users have quiesced.

## Validation

~~~sh
python3 -IB tests/test_x86_counted_completion.py --compiler "$K"
~~~

The [host campaign](../tests/test_x86_counted_completion.py) checked
all 64 slots with 1,088 operation-by-operation allocation comparisons,
1,547 unchanged refusals, 512 successful posts from eight threads
and 128 races between registration and posting. It exercised count
saturation, persistent consumption, withdrawal, malformed tickets,
stale epochs, an occupied lock and epoch exhaustion. This module does
not implement multiple queued waiters, IRQ delivery or timer policy.
