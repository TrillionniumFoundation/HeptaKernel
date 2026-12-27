# Stop a four-thread group from any running task

The [four-way PIT profile](disk-init-quad-quantum.md) ordinarily
runs until all three workers exit individually. The
[new program](../tests/fixtures/disk_init_quad_stop.S) lets any one
member terminate the process after an identity query while the three
other members are still runnable.

The [composer](../tools/compose_disk_init_quad_stop.py) checks the
caller against the four-member turn and the precise interrupt count.
For each completed weighted round the group has received eight PIT
interrupts. Within the current round the four positions require
0, 4, 6 or 7 additional deliveries. The existing process bridge
must acknowledge the exit before the owner releases its ticket.

The [HIA retirement function](../src/disk_init_quad_stop_v1.inc.hepta)
checks whether the fourth slot belongs to the caller. It verifies
the released entry for a caller or marks a ready fourth sibling
terminal using its exact original ticket. The earlier record still
contains the first three pre-exit entries. Word 341 stores the fourth.
The recorded sibling count is three and no individual exit code is
synthesized for a cancelled sibling.

## Evidence

The [host test](../tests/fixtures/disk_init_quad_stop.c) checks
every supported active position, including the last worker in the
last weighted round. It records 40 exits, 120 sibling retirements and
10,480 refused operations across the two process bridge phases.

The [guest test](../tests/test_disk_init_quad_stop.py) terminates the
group from each of its four members on PC and Q35. It reconstructs
the saved frames from the earlier yields and timer events. It checks
all four original entries, all four terminal entries, each stack,
the latest owner and the precise process result. The eight additional
boots cover 24 sibling retirements.

The complete suite covers 144 boots, including the previous 136 cases,
across PC and Q35. It captured 6,534 IRQ0 events and 3,760 switches
and rejected 15,552 modified observations. The static stack bounds
are 21,720 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_quad_stop.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-quad-stop-20261226 --replay
"$@" --qemu "$QEMU" --output build/quad-stop
"$@" --output build/quad-stop --replay --pack build/quad-stop-pack
"$@" --output build/quad-stop-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
The four-way path assumes three ready siblings on the exiting CPU.
The earlier parked-parent cancellation remains a separate three-task
case. This test does not cover concurrent exits on other CPUs, group
signals, shared-page release or PID recycling. Default boot is unchanged.
