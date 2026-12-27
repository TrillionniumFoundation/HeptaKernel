# A private futex with two runnable workers

The [three-thread user program](../tests/fixtures/disk_init_trio_futex.S)
runs the [timer workload](disk-init-trio-quantum.md) through its last
weighted round. During the final round the parent increments the
shared progress word at `0x600000`. It calls `FUTEX_WAIT_PRIVATE` on
that value. The first worker requests a single wake before checking
its own ID. The second worker repeats that wake after the first one
has exited. The parent checks the shared counter after it resumes.

The [HIA implementation](../src/disk_init_trio_futex_v1.inc.hepta)
uses the typed word supplied by the existing little-endian adapter.
For a successful comparison it checks the first worker's saved frame,
sets the wait bit on the current parent and releases the owner while
retaining that bit. The first worker wakes exactly one ready-table
entry. The second wake must return zero. Only after the second worker
exits can the parent resume. Its saved wait frame still carries the
key, operation and comparison argument.

The mismatch case requests a value one greater than the observed
counter. The parent must receive `-EAGAIN` without losing its ticket.
It then yields voluntarily and both workers must get zero from wake.
The [composition](../tools/compose_disk_init_trio_futex.py) uses the
same generation checks in both cases. Task words 314 through 319
retain the comparison result, three owner tickets, observed word and
final operation. A separate group-exit profile uses the same space
only after that group has already stopped.

## Evidence

The [host test](../tests/fixtures/disk_init_trio_futex.c) supplies the
typed observation directly to the compiled scheduler. Across all three
budgets it checks three waits and wakes, three mismatches, nine empty
wakes and 2,085 refusals. Inputs include repeated requests, altered
saved frames, incorrect sampled words and changes to each ready entry.
The test compares the entire task and caller state after a refusal.
The guest additionally exercises the typed user-word adapter.

The [guest test](../tests/test_disk_init_trio_futex.py) runs the three
budgets on PC and Q35. In the six new boots it checks four parked
parents, four successful notifications, two comparison failures and
eight empty wakes. These include all six second-wake attempts.

The complete suite covers 110 boots, including the previous 104 cases,
across PC and Q35. It captured 4,704 IRQ0 events and 2,726 switches
and rejected 8,152 modified observations. The static stack bounds
are 21,224 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_trio_futex.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-trio-futex-20261226 --replay
"$@" --qemu "$QEMU" --output build/trio-futex
"$@" --output build/trio-futex --replay --pack build/trio-futex-pack
"$@" --output build/trio-futex-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This single-CPU profile covers one private word and one potential waiter
with a fixed wake order. It does not cover hashed queues, concurrent
wake arbitration or timeouts. The default boot profile stays unchanged.
