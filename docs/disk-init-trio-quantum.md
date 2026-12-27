# Timer slices for three cloned disk-init threads

The [user workload](../tests/fixtures/disk_init_trio_quantum.S) enters
the same shared process as the [cooperative trio](disk-init-thread-trio.md).
The three threads first rotate once with `sched_yield` so each has a
saved continuation. During the middle rounds each thread increments
a local register and writes it to its own stack in a loop with no system
calls. A timer switch is needed to leave that loop. On return the thread
checks its private progress and iteration count before reading its ID
again. The final round uses one yield and two individual exits, then
the parent calls `exit_group(42)`.

The [native HIA callback](../src/disk_init_trio_quantum_v1.inc.hepta)
allocates four consecutive PIT deliveries to thread 1, two to thread 2
and one to thread 3. Each seven-delivery period produces three context
switches. The supported workloads have one, three or six such periods.
These are fixed interrupt counts. Time spent inside an instruction,
the kernel or the emulator can differ across observations.

The [composer](../tools/compose_disk_init_trio_quantum.py) keeps the
original waiting and clone-series callbacks on their existing branch.
For the active trio, a tick must agree with the most recent timer
receipt, the turn, three ready entries, owner ticket, ID query, current
stack and allowed work-loop instruction. A slice boundary uses the
existing HIA release, claim and frame-copy path. The recipient is either
a saved syscall return or a checked interrupt frame. A resumed loop
gets a completion marker in R13. Its counter and private stack belong
to the suspended task.

## Evidence

The [host test](../tests/fixtures/disk_init_trio_quantum.c) calls the
scheduler and timer functions directly. A build with the extra observer
export must retain the guest code as its exact text prefix. The test
covers 70 supplied ticks, 30 switches and resumes, six individual exits
and 8,210 rejected observations. It checks that a rejection leaves the
queue, interrupted registers and timer record unchanged.

An earlier trial routed every timer event through the new selector.
The additional work shifted the old 64-slot test's interrupt observation
from a `gettid` return to an earlier `clone` return. The final image
keeps the selector on the nonwaiting branch after the initial pair.
All earlier register and interrupt-site checks still apply.

The [guest verifier](../tests/test_disk_init_trio_quantum.py) checks
98 boots on PC and Q35 including the previous 92 cases. In the six
new runs the weighted phase accounted for 80, 40 and 20 interrupts
on the parent, first worker and second worker respectively. These led
to 60 timer handoffs. On each delivery the verifier reconstructs the
expected stack, identity, system-call return address, iteration and
work-loop site and checks that the local counter increases within
each slice. The complete suite captured 4,040 interrupts and 2,378
switches and rejected 5,748 modified observations. The static stack
bounds are 21,224 bytes for IRQ and 59,016 bytes for syscall entry.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_trio_quantum.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-trio-quantum-20261226 --replay
"$@" --qemu "$QEMU" --output build/trio-quantum
"$@" --output build/trio-quantum --replay --pack build/trio-quantum-pack
"$@" --output build/trio-quantum-pack --replay
```

The published capture uses [portable command paths](disk-init-scheduler-captures.md).
This separate single-CPU image uses predetermined time slices with
three runnable threads. It does not implement Linux dynamic priority,
general fair scheduling or simultaneous execution on multiple CPUs.
The default boot profile stays unchanged.
