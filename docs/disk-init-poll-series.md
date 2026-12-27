# Repeated user waits and generation-checked redispatch

The [test image](../tests/test_disk_init_poll_series.py) reuses one pair
of disk-init jobs for a sequence of bounded timer waits. The caller A
starts with a countdown in R12, passes the current number of milliseconds
to `poll(NULL, 0, ms)`, and decrements its countdown only after a successful
return. B executes the existing CPL3 counter loop while A is parked.
The test applies the [single-wait rounding rule](disk-init-poll-wait.md)
on every request. The original disk loader, typed syscall adapter, IRQ entry
and ready table primitives are unchanged.

## Ownership and timing

The [HIA functions](../src/disk_init_poll_series_v1.inc.hepta) and
[composer](../tools/compose_disk_init_poll_series.py) use the number of
post-PIT switches to determine the current generation. At the beginning
of round `j`, counting from zero, A owns generation `10+j` and B is
ready at generation `9+j`. When A parks, B claims generation `10+j`.
After timeout B releases that ticket and A resumes at generation
`11+j`. Both ticket values from the last wait must match before another
round can begin. The two original task slots are kept throughout.

The saved frame must carry the remaining count and timeout. Re-arming
checks the previous deadline, the last observed tick, the wake receipt
and the decreasing timeout. The controller clears the wake receipt for the
new round only after the context transfer. A successful group exit validates
the final count and retires both slots. A 33rd poll attempts no transfer
and reports diagnostic 22 with A still held, B ready and the process record
unchanged. The fixture keeps the final pair of receipts and the initial
budget. The external QEMU log separately retains every PIT delivery.

| Requested rounds | Completed waits | Extra PIT interrupts | Final A generation | Outcome |
| ---: | ---: | ---: | ---: | --- |
| 2 | 2 | 4 | 12 | Group exit |
| 11 | 11 | 23 | 21 | Group exit |
| 32 | 32 | 100 | 42 | Group exit |
| 33 | 32 | 103 | 42 | Limit refusal |

## Checks

The test rebuilds the previous image and verifies the extended executable
and native object hashes. It adds an export to the host observer and requires
all the original guest text to remain byte identical. The host model walks
every budget from 1 through 33 with independent tick arithmetic. It checks
560 complete waits, 6,324 rejected stale admissions, 3,360 rejected wake
inputs and one refusal at the round limit. Refusals must preserve the
measured syscall, timer-frame and task records.


The 38 cold boots cover PC and Q35 with 30 earlier tests on the extended
image. The captured 1,752 timer observations and 914 changes of owner
include 154 waits from the eight new disks. Six of those disks exited
with both tickets retired. Two retained the live tickets on a refusal.
Raw and compressed replays reject all 942 altered observations.

The linked direct-call graph reaches 966 entries. The IRQ bound is 14,360
bytes and leaves 247,784 bytes. The scheduling branch requires 12,648
bytes. The longest syscall path is the bridge at 57,448 bytes with
204,696 bytes left.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_poll_series.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-poll-series-20261226 --replay
"$@" --qemu "$QEMU" --output build/poll-series
"$@" --output build/poll-series --replay --pack build/poll-series-pack
"$@" --output build/poll-series-pack --replay
```

This is a single-CPU experiment with an explicit countdown protocol. It
does not implement a descriptor table wait queue, an unlimited loop,
cross-CPU migration or interruption by a signal. The default image is
unchanged.
