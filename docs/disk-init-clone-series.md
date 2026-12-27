# Repeated child lifetimes in a shared disk-init process

The [user program](../tests/fixtures/disk_init_clone_series.S) starts
with the [shared wait](disk-init-join-order.md) on thread 2. It then
creates children one at a time until the last requested TID. Each child
checks its shared TID, writes that value on the second stack, calls
`gettid`, and passes the result to `exit`. The parent sleeps on the
published TID with `FUTEX_WAIT`. After returning it requires the cleared
TID, the unchanged adjacent sentinel and the exited child's stack value
before creating the next child. The last parent checks its own ID and
issues `exit_group(42)`.

## Lifetime checks

The [scheduler](../src/disk_init_clone_series_v1.inc.hepta) keeps a
64-entry ready table inside the original 2,304-byte workspace. It
validates every slot on each call. TID 1 belongs to the parent and
TID 2 retains its earlier terminal generation. TIDs 3 through 64 use
fresh slots in increasing order. Every exited child stays retired.
The parent generation advances once per join. An attempt to create
another child with all slots used returns `-EAGAIN` without changing
any slot or the user word.

The first two threads run under unequal weights and 35 timer deliveries.
Further children use the shared stack one at a time after the previous
child has exited. Scheduling after the initial pair is cooperative
through the parent's wait and its child's exit. These are real user
returns from cloned frames. At no time are three threads live.

The [typed adapter](../src/disk_init_series_tid_v1.inc.hepta) accepts a
bounded publication code carrying TID 3 through 64. Like the earlier
pair it touches only four bytes at the start of the copy view.
Before restoring a suspended frame, the scheduler checks the saved
registers, user stack, syscall site and expected lifetime. Timer
observations after the first pair recheck the same receipt history
and ready table in the [PIT callback](../src/disk_init_series_tick_v1.inc.hepta).

## Evidence

The [host trial](../tests/fixtures/disk_init_clone_series.c) seeds the
state immediately after the first join. It tests all 62 additional
children, four exhausted requests, 248 callback deliveries and 25,048
rejections. These include a retired exit trying to clear a new value,
changes to each of 64 ready words, mismatched owner generations and
modified suspended frames. A separate observer export is checked to
preserve the exact guest text prefix before the host calls it.

The [guest test](../tests/test_disk_init_clone_series.py) boots 86 disks
on PC and Q35, including 80 previous cases. The six new runs cover
last TIDs 3, 9 and 64 on both boards. They check 146 joins and both
capacity refusals. Each capacity run took six more PIT interrupts
during the sequence. The verifier reconstructs the interrupted frames
from the QEMU trace and compares the final syscall, process, timer and
task state with the QMP observations. Across all runs it checked 3,480
interrupts, 2,048 switches and 3,448 rejected evidence mutations.
The static stack bounds are 18,008 bytes on the IRQ path and 59,016
bytes on the syscall path.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_clone_series.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-clone-series-20261226 --replay
"$@" --qemu "$QEMU" --output build/clone-series
"$@" --output build/clone-series --replay --pack build/clone-series-pack
"$@" --output build/clone-series-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This separate single-CPU test image leaves the default profile unchanged.
It uses fixed call sites, thread IDs, one futex word and two stack
addresses. It does not implement general Linux thread creation, PID
recycling, a shared futex queue or a multi-CPU process.
