# A timed private futex wait in the disk-init scheduler

The [private futex pair](disk-init-futex-pair.md) can now run a single
relative wait with a finite timeout. A parks and B receives its first
user scheduling turn after the wait. B can issue a notification and
yield back to A. In a separate workload B keeps counting in user mode
until IRQ0 expires the wait. Each outcome permits only one wake.
The test uses a single CPU, so the two kernel paths execute serially.

## Reading the timeout

For `FUTEX_WAIT_PRIVATE` at `0x600000`, the guest may supply the
address `0x600008` in R10. The [HIA route](../src/disk_init_futex_time_v1.inc.hepta)
uses a [bounded little-endian reader](../src/disk_init_futex_read_v1.inc.hepta)
to check the operation, address and two 64-bit timespec fields. This
image accepts seconds equal to zero and 1 through 60,000,000 nanoseconds.
The compiled adapter conveys the observed 32-bit user word and the
duration to the scheduler in separate fields of one argument. Bit 62 tags
this observation. A null timeout still enters the previous untimed path.

The [HIA scheduler](../src/disk_init_futex_timer_v1.inc.hepta) checks
the sampled word, ready table, saved caller frame and tick range before
publishing a timed wait. A mismatch returns `-EAGAIN` without arming.
An out-of-profile timespec produces diagnostic 22 before any transfer.
The largest accepted start count is `UINT64_MAX - 8`, allowing seven
subsequent timer deliveries and room for the IRQ code's next-arm count.

## Resolution and ownership

A complete timer period is counted after the next interrupt. The relative
span is `1 + ceil(nanoseconds / 10000000)` deliveries with the existing
PIT divisor of 11,932. This is a coarse interrupt-count policy. The PIT
is rearmed on each event, so the span is not a measured elapsed duration.
A request for 1 ns does not imply 1 ns wake precision.

| Task work word | Meaning while armed |
| ---: | --- |
| 106 | Address of the compared word |
| 107 | Initial PIT delivery count |
| 108 | A's ticket before it parked |
| 109 | Zero, then the B ticket for a notification or the value `-110` for expiry |
| 110 | Compared value |
| 111 | Last accepted timer count |
| 286 | Timeout in nanoseconds |
| 287 | Absolute target count, replaced by 231 on group exit |

At each interrupt the dispatcher requires the exact prior count, the
recomputed deadline, the saved word and call arguments and both ticket
generations. The earlier poll countdown check applies only to the poll
path. An expired futex returns `-ETIMEDOUT` in the live A frame after B
is saved. A notification keeps B running until its yield. Further ticks
after either decision leave the other result unavailable.

## Validation

The [host test](../tests/fixtures/disk_init_futex_timer.c) computes the
span by repeated subtraction. It checks the first value, penultimate
value and last value in each of six 10 ms bands and tries a notification
at every possible tick before the deadline. The same inputs also run to
expiry. One extra case starts at the highest allowed tick. The 100 trials
produced 81 notifications, 19 timeouts and 2,732 refusals. These include
altered frame and ticket inputs, bad timespec fields and a stale worker
trying to wake A after expiry. The additional timer export must leave the
full guest text as a byte-for-byte prefix of the host object.

The [guest campaign](../tests/test_disk_init_futex_timer.py) verifies 58
cold boots on PC and Q35 including all 46 earlier cases. The 12 new disks
produced four notifications, six expirations and two upper-bound
refusals. In the expiration cases the user-mode counter of B advanced
during the two, three or seven extra interrupts before A resumed. The
notification cases returned before the next interrupt. The host trial
separately delivered interrupts after an early wake to check cancellation.

The complete campaign captured 2,476 PIT events and 1,264 changes of
owner. Both replays rejected 1,714 altered observations. The linked
direct-call analysis reaches 976 entries. The interrupt bound of 17,352
bytes leaves 244,792 bytes. The scheduling branch requires 17,848 bytes.
The longest syscall path is the bridge at 58,520 bytes with 203,624 left.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_futex_timer.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-futex-timer-20261226 --replay
"$@" --qemu "$QEMU" --output build/futex-timer
"$@" --output build/futex-timer --replay --pack build/futex-timer-pack
"$@" --output build/futex-timer-pack --replay
```

This separate test image uses fixed syscall sites, one possible waiter,
one private key and a single CPU. General user addresses, multiple waiters,
clock selection, signals, concurrent SMP wake operations and the default
boot profile remain outside its scope.
