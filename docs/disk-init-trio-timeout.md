# A timed futex while two sibling threads are runnable

The [untimed three-thread wait](disk-init-trio-futex.md) has one
possible waiter. This [user program](../tests/fixtures/disk_init_trio_timeout.S)
supplies a relative timespec at `0x600008` and a private word at
`0x600000` after three-way scheduling. Thread 2 either wakes the
parent immediately or keeps counting on its own stack until the
timer marks expiry. Thread 3 attempts another wake. The parent
does not resume until both siblings have exited.

## Resolution

The [composer](../tools/compose_disk_init_trio_timeout.py) uses the
existing typed timespec path, capped at 60,000,000 ns. The
[HIA code](../src/disk_init_trio_timeout_v1.inc.hepta) requires the
first tick to agree with the accounted weighted phase. It computes
the delivery count as one plus the requested interval rounded up to
whole 10 ms units. Each event checks the worker's registers and stack,
the saved wait arguments, the previous tick, the absolute count at
expiry, and all three ready entries.

| Task word | Meaning during the timed phase |
| ---: | --- |
| 107 | Start count after weighted scheduling |
| 108 | Requested relative nanoseconds |
| 109 | Absolute PIT count for the deadline |
| 110 | Last count accepted before resolution |
| 111 | Pending (0), notified (1) or expired (2) |

On expiry, the IRQ handler clears the waiting bit and writes
`-ETIMEDOUT` into the saved parent frame. The worker continues on
its own stack and observes that its subsequent wake returns zero.
When the notification wins, no error is recorded. Later timer events
recheck the completed state without altering the result. Every run
checks the comparison word, the timespec and the second empty wake.

## Evidence

The [host test](../tests/fixtures/disk_init_trio_timeout.c) directly
supplies the tagged duration to the compiled scheduler. It exercises
both edges of six time bands and every wake opportunity through expiry.
It checks 81 early notifications, 18 expirations, 249 active timer
events, 315 late events and 9,801 refused inputs. A build with one extra
observer must preserve the exact guest code prefix. The guest boots
exercise the typed timespec reader and the actual timer.

The [guest test](../tests/test_disk_init_trio_timeout.py) adds four
cases on each of PC and Q35. One thread wakes the 1 ns request early.
The other runs let requests of 1 ns, 10,000,001 ns and 60,000,000 ns
expire after 2, 3 and 7 deliveries. Across both boards the test checks
two notification winners and six timeouts spanning 24 PIT deliveries
after the weighted phase.

The complete suite covers 118 boots, including the previous 110 cases,
across PC and Q35. It captured 5,162 IRQ0 events and 2,968 switches
and rejected 9,770 modified observations. The static stack bounds
are 21,464 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_trio_timeout.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-trio-timeout-20261226 --replay
"$@" --qemu "$QEMU" --output build/trio-timeout
"$@" --output build/trio-timeout --replay --pack build/trio-timeout-pack
"$@" --output build/trio-timeout-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This separate image uses counts of delivered PIT interrupts. It makes
no guarantee of host elapsed time or monotonic-clock precision. It
covers one waiter, two workers, one private word and one CPU. The
default boot profile stays unchanged.
