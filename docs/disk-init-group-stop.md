# Exit a disk-init thread group from a live member

The [timer trio](disk-init-trio-quantum.md) previously called
`exit_group` after both workers had exited. This
[user program](../tests/fixtures/disk_init_group_stop.S) also lets
each of the three threads end the group while both siblings are still
runnable. It uses one CPU, the same shared image and three stacks.

The [composer](../tools/compose_disk_init_group_stop.py) routes the
new operation after the existing call-site, frame, group and generation
checks. The [HIA handler](../src/disk_init_group_stop_v1.inc.hepta)
accepts a request after the first cooperative round and before the
ordinary terminal round. It checks the caller's ID and stack, its
latest identity query, elapsed PIT count and expected turn. The caller
must be the only current owner. The normal process bridge must report
the requested group exit before the scheduler changes any ticket.

The scheduler retires the caller by its held generation. Each sibling
has a ready entry without a CPU. An exact compare-and-exchange sets
the terminal bit directly, preserving its generation and assigning no
new owner. All three original tickets and the calling ID stay in the
task record. No sibling frame is resumed or discarded by this path.
The individual exit counters stay separate from group cancellation.

## Evidence

The [host test](../tests/fixtures/disk_init_group_stop.c) constructs
the 30 possible active positions across the three supported budgets.
It models the process bridge acknowledgement and calls the actual
linked scheduler object. Sixty sibling retirements preserve their IDs
and generations. The test checks 7,140 refusals, including stale
receipts, repeated completions and attempts to commit before the
process has exited.

The [guest test](../tests/test_disk_init_group_stop.py) exits the group
on both PC and Q35 from the leader in round 1, the first worker in
round 2 and the second worker in round 6. It verifies the return sites
and the last PIT observation, each sibling's original generation,
all three terminal entries, zero current owners and the group result.
These six runs account for twelve sibling retirements.

A trial that added a wrapper to every call changed the interrupt
observation in the earlier 64-slot case. The final composition routes
the active groups after the original admission checks and preserves
that regression's register and interrupt checks.

The complete suite covers 104 boots, including the previous 98 cases,
across PC and Q35. It captured 4,354 IRQ0 events and 2,534 switches
and rejected 6,932 modified observations. The static stack bounds
are 21,224 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_group_stop.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-group-stop-20261226 --replay
"$@" --qemu "$QEMU" --output build/group-stop
"$@" --output build/group-stop --replay --pack build/group-stop-pack
"$@" --output build/group-stop-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This separate single-CPU image stops one three-thread group with two
ready siblings. It does not cover sleeping or concurrently executing
siblings, PID reuse or release of the shared mapping. The default boot
profile stays unchanged.
