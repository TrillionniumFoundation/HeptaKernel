# A timed poll from the disk-init user process

The [disk program](../tests/fixtures/disk_init_poll_wait.S) executes x86-64
syscall 7 with zero file descriptors. A positive timeout lets the second job
run on the same CPU until PIT IRQ0 wakes the caller. This is a separate
test image built on the [thread exit profile](disk-init-thread-exit.md).

## Timing and context

The [HIA controller](../src/disk_init_poll_wait_v1.inc.hepta) accepts
`poll(NULL, 0, delay)` at the declared instruction site after the initial
35 PIT interrupts. The bounded range is 0 through 60 milliseconds. The
controller verifies the callback address, frame length, caller, peer,
generation, stack and timer phase. A zero timeout sets the user return
register to zero without changing owners.

With a positive delay the controller sets A's wait bit before releasing its
ticket. It saves A's syscall frame with a zero return value and restores B
through the existing HIA switch. B resumes its CPL3 counter loop. Every
subsequent IRQ must identify B's active stack and generation, A's blocked
ready word, the saved A frame and a consecutive tick. An early ready scan
must fail. At the deadline HIA wakes A exactly once, saves B, claims A's
next generation, and restores A's suspended syscall as the IRQ return
frame. A checks the return value and exits its group through the original
process bridge.

The original PIT setup uses divisor 11,932. For a nominal 10 ms interval
the policy rounds up to whole intervals and adds one for the partial
interval already in progress. This bounds the requested delay in guest
tick units. The experiment does not measure elapsed wall time.

| Request | Additional user timer deliveries | Last tick | Outcome |
| --- | ---: | ---: | --- |
| 0 ms | 0 | 35 | Immediate return |
| 10 ms | 2 | 37 | Resume A |
| 11 ms | 3 | 38 | Resume A |
| 60 ms | 7 | 42 | Resume A |
| 61 ms | 0 | 35 | Profile refusal |
| 10 ms, altered task tag | 0 | 35 | Profile refusal |

The five words at scheduler offsets 856 through 888 record the initial
tick, deadline, last observed tick, requested milliseconds and wake tick.
Admission reserves space for the maximum seven additional ticks before
the underlying PIT counter limit. Refusals return diagnostic 22 to this
test runtime. The test does not claim Linux errno behavior for otherwise
valid waits outside its range.

## Evidence

The host check adds an observation export for the numeric timer decision.
The entire guest text must be a byte-identical prefix of this object. The
host invokes the polling and timer decisions using local data at the same
addresses. Its independent repeated-subtraction model covers all 61 in-range
delays and the highest admitted initial tick. Ten altered requests and
nineteen malformed timer cases must leave the measured data unchanged.

Thirty PC and Q35 cold boots cover all six poll disks per machine plus
the 18 earlier thread, group-exit and timer controls. Across the campaign
1,012 user timer observations include 24 additional deliveries to B during
six timed waits. Two polls return immediately and four enter the diagnostic
path. Both raw and packed replay reject 654 altered observations, including
all five timing words and the saved and terminal timeout registers.

The direct-call analysis of the linked image visits 961 entries. The
IRQ bound is 14,360 bytes, leaving 247,784 bytes. The scheduling branch
uses 12,648 bytes. The bridge remains the deepest syscall branch at 57,448
bytes and leaves 204,696 bytes.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_poll_wait.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-poll-wait-20261226 --replay
"$@" --qemu "$QEMU" --output build/poll-wait
"$@" --output build/poll-wait --replay --pack build/poll-wait-pack
"$@" --output build/poll-wait-pack --replay
```

This single-CPU experiment permits one finite descriptor-free wait at a
fixed point in a two-job test. Descriptor readiness, general user buffers,
negative infinite waits, signal interruption, cross-CPU wakeups and the
default boot path remain outside this profile.
