# Time out the second futex waiter independently

The [two-waiter queue](disk-init-quad-futex.md) previously kept
both callers parked until the next thread notified them. This
[program](../tests/fixtures/disk_init_quad_timeout.S) supplies a
relative timespec only for the second wait. Both waiters use the
same 32-bit private word.

Thread 3 can request two wakeups immediately, or count on its own
user stack while PIT interrupts arrive. At expiry the [HIA IRQ
handler](../src/disk_init_quad_timeout_v1.inc.hepta) makes only the
second task ready. It sets the saved return to -110, clears just
the second bit in the pending mask and signals the counting thread.
The leader stays parked until the wake. User code checks whether
that wake returned one or two, verifies an empty follow-up wake
from thread 4 and checks both restored wait results.

## Clock and receipts

The [composer](../tools/compose_disk_init_quad_timeout.py) routes
the typed timespec through the same bounded 10 ms count conversion
as [the three-thread profile](disk-init-trio-timeout.md). The
duration is in 1 through 60,000,000 ns. A relative request consumes
one initial delivery plus the duration rounded up to whole 10 ms
intervals. The initial count is 35. A pending wake must match the
last delivered interrupt. A completed wake tolerates later counts
and refuses a clock that has moved backward.

The timer router handles this format only when the existing wait and
successor checks do not recognize the key. It requires the second
ticket, a nonzero high field, the expected initial tick and the
four-member marker. The host exercises this same router.

Word 106 retains the original 32-bit second ticket, a 26-bit
duration and the number of charged deliveries in bits 58 through
63. The largest elapsed count is seven. This extra check detects a
change to either a nanosecond value within the same tick or a
last-delivery count within the same band. Words 107 through 111
retain the start count, duration, deadline, accepted count and
outcome. The queue separately retains the wake count and the
outgoing wait tickets.

## Evidence

The [host driver](../tests/fixtures/disk_init_quad_timeout.c)
checks three durations in each of six bands and all notification
positions up to and including expiry. It observes 81 notifications
before expiry, 18 expirations, 249 active ticks and 216 late ticks.
Each trial includes comparison failures, both waits, two notifying
callers, three worker exits and group exit. The 99 trials cover
1,188 handoffs and 235,980 refusals. The test checks that exporting
the IRQ routine for the host leaves the guest code prefix intact.

The [guest test](../tests/test_disk_init_quad_timeout.py) checks
a 1 ns request notified immediately and requests of 1 ns, 10,000,001
ns and 60,000,000 ns expiring after 2, 3 and 7 deliveries. Across
PC and Q35 the eight runs cover six tail expirations and 24 extra
PIT deliveries. Each interrupt checks the counting task's register
image and forward progress. The terminal snapshot checks every
byte of the four-thread workspace.

Early pilots exposed two integration issues. The second caller's
comparison left 0x202 in the flags instead of the required 0x246.
The fixture now clears the unused R8 argument before entry. The
first successful timer route then shifted the interrupt location
in the 64th-successor test. Testing the timer receipt only on the
unknown-key branch restored the original exact register trace.

The complete suite covers 166 boots, including the previous 158 cases,
across PC and Q35. It captured 7,328 IRQ0 events and 4,330 switches
and rejected 20,216 modified observations. The static stack bounds
are 25,704 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_quad_timeout.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-quad-timeout-20261226 --replay
"$@" --qemu "$QEMU" --output build/quad-timeout
"$@" --output build/quad-timeout --replay --pack build/quad-timeout-pack
"$@" --output build/quad-timeout-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This profile admits one timed tail and an untimed head in one
fixed queue, with an initial wake request of at least two. It uses
delivered PIT counts on one CPU. It makes no wall-time guarantee
and does not enable group cancellation with a pending timed tail.
The default boot profile stays unchanged.
