# Exit a group that has an outstanding futex wait

The [user program](../tests/fixtures/disk_init_trio_cancel.S) starts
three threads and completes the weighted phase. The leader waits on
the private word at `0x600000`. The first worker checks the other
stacks and the shared word, then calls `exit_group(42)` before any
wake attempt. The other two threads never run again.

## Ownership and cancellation

The [HIA owner check](../src/disk_init_trio_cancel_v1.inc.hepta) admits
the worker only on the first turn after a successful wait. It requires
the ready entries, generations and release receipts, the waiting bit,
the saved parent frame, the typed comparison and the deadline state
from the [timed wait](disk-init-trio-timeout.md). In this path the
last identity query belongs to the parent. The first worker has yet
to request its own identity. The PIT observation must agree with the
last accepted timer event, or with the last weighted slice for an
untimed wait.

The [composer](../tools/compose_disk_init_trio_cancel.py) reuses the
existing process exit bridge and [group exit](disk-init-group-stop.md)
commit path. After process acknowledgement the worker retires by
its own token. The parent's transition clears the wait bit and sets
the terminal bit with the same compare-and-exchange. The other
sibling retires from its ready state without a claim.

The task record retains the pre-exit entries, including the original
wait bit on the parent. Word 111 records cancellation (3). The prior
deadline and last delivered count remain available for inspection.
A late event must leave the retired task words and saved parent
result unchanged.

## Evidence

The [host test](../tests/fixtures/disk_init_trio_cancel.c) creates
three untimed waits and 162 timed waits across the supported budgets.
For each time band it covers both edges and every position before
expiry. It checks 336 active ticks, 162 late ticks and 45,705 refused
operations. The host supplies the typed observation and process
acknowledgement. The guest exercises the actual adapters.

The [guest test](../tests/test_disk_init_trio_cancel.py) adds
untimed, 1 ns and 60,000,000 ns requests on both PC and Q35. All six
resolve through cancellation before any further PIT delivery. It
compares the entire 2,560-byte task area, the final process record,
all user returns observed at interrupts and the terminal CPU state.
The last successful syscall restored the worker with a zero return
value. The test checks that value separately from the worker ID.

The complete suite covers 124 boots, including the previous 118 cases,
across PC and Q35. It captured 5,512 IRQ0 events and 3,148 switches
and rejected 10,990 modified observations. The static stack bounds
are 21,464 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_trio_cancel.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-trio-cancel-20261226 --replay
"$@" --qemu "$QEMU" --output build/trio-cancel
"$@" --output build/trio-cancel --replay --pack build/trio-cancel-pack
"$@" --output build/trio-cancel-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This single-CPU profile cancels one private wait with one other ready
sibling. It does not establish simultaneous timer arbitration on
another CPU, signal delivery, release of stack pages or PID reuse.
The default boot profile stays unchanged.
