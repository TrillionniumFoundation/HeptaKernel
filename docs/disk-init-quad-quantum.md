# Four-way PIT preemption on the disk-init path

The [user program](../tests/fixtures/disk_init_quad_quantum.S) first
performs the [four-thread clone sequence](disk-init-thread-quad.md).
All four tasks yield once before the weighted rounds. During a slice
each task counts on its own stack until it loses the CPU and resumes.
In the final round the three workers exit and the parent checks all
four stack counters before group exit.

The [composer](../tools/compose_disk_init_quad_quantum.py) retains
the previous three-way timer budget and adds a fourth slice when the
queue records four members. The parent runs for four delivered PIT
interrupts, the first worker for two, then the remaining workers for
one each. The HIA selector derives the current member, its expected
turn, the switch boundary and the next saved frame from the number of
deliveries. All four members must still have their expected generations
and release records.

The [receipt check](../src/disk_init_quad_quantum_v1.inc.hepta) limits
the active phase to 48 deliveries after the initial pair. It binds
each recorded count to the correct turn within an eight-delivery
round. After the last active slice it permits the final cooperative
handoffs. A partially consumed round requires an exact match.

## Evidence

The [host test](../tests/fixtures/disk_init_quad_quantum.c) drives
the HIA interrupt callback and syscall selector, exercising 80 ticks,
40 timer switches, 40 resumes, nine individual exits and 10,360
refusals. The guest code must match the prefix of an object exposing
the additional test entry.

The [guest test](../tests/test_disk_init_quad_quantum.py) checks the
three supported timer workloads on PC and Q35, including a retry after
a conflicting fourth stack. The six new boots account for 80, 40, 20
and 20 PIT deliveries on the respective tasks. They perform 80 timer
handoffs. The verifier checks the interrupted registers, stack, loop
position, per-slice counter growth and terminal records.

The complete suite covers 136 boots, including the previous 130 cases,
across PC and Q35. It captured 6,092 IRQ0 events and 3,524 switches
and rejected 13,694 modified observations. The static stack bounds
are 21,720 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_quad_quantum.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-quad-quantum-20261226 --replay
"$@" --qemu "$QEMU" --output build/quad-quantum
"$@" --output build/quad-quantum --replay --pack build/quad-quantum-pack
"$@" --output build/quad-quantum-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This is a fixed 4/2/1/1 delivery policy on one CPU. It does not infer
wall-clock service, implement Linux dynamic weighting or migrate tasks.
The default boot profile stays unchanged.
