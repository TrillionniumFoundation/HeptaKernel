# HIA queue exchange on two or four CPUs

The [HIA extension](../src/x86_smp_exchange_v1.inc.hepta) runs on a
bootstrap CPU and a secondary CPU. The [queue](x86-run-queue-v1.md)
supplies the common reservation, publication, consumption and retirement
code. Both CPUs run with interrupts disabled. This is a fixed QEMU bring-up
test. It has no scheduler, user processes, CPU hotplug or interrupt routing.

## Boot and traffic

The [test bootstrap](../tests/fixtures/x86_smp_exchange/start.S) copies a
16-bit trampoline to physical 0x8000 and installs supervisor mappings for
the first 6 MiB and the local APIC. The fixture supplies a private 64 KiB
stack to each CPU. It calls the same HIA entry on both CPUs. It never
advances the queues.

HIA checks a 4096-byte arena at 0x400000, the APIC base MSR, the BSP bit
and the local xAPIC ID. CPU 0 sends INIT, deassert and a single startup IPI
to ID 1. Each delivery-status poll has a fixed limit. The sequence uses the
emulated controller's immediate delivery. It supplies no hardware timing
calibration, MADT enumeration, x2APIC support or hardware qualification.

The bootstrap CPU publishes tokens 1 through 4096 in the request ring.
The secondary CPU consumes each token in sequence and publishes the token
plus 65536 in the response ring. CPU 0 checks the result before advancing.
Each operation has a retry bound. The rings use offsets 0 and 1088.
A successful run retires each slot 64 times. The last sequence of each slot
must be 128 and every payload must be zero. The checker also compares
both CPU return values, the AP completion word and every padding byte.

## Reproduction

Use the pinned kernel compiler and QEMU wrapper described in the
[rebuild guide](disk-init-integrated-compat.md). GNU as, ld and objcopy
must reproduce the three recorded ELF32 identities.

```sh
python3 -I -S -B tests/test_x86_smp_exchange.py \
  --compiler "$K" --qemu "$Q" --output build/smp
python3 -I -S -B tests/test_x86_smp_exchange.py \
  --compiler "$K" --qemu "$Q" --output validation/x86-smp-exchange-20261226 --replay
```

The [recorded campaign](../validation/x86-smp-exchange-20261226/summary.json)
contains 20 positive runs per machine and two refusal boots per machine.
The refusal images present a short arena or the wrong CPU role and must
leave all 4096 bytes unchanged. The harness checks one changed bit in every
64-bit word of the first observation for each board and case. The compressed
archive holds the raw 4120-byte records in report order. Replay rebuilds the
images and checks the saved records without launching VMs.

Only one request is outstanding at a time in the two-CPU guest. Native multi-writer
stress is separate. Kernel preemption, contested migration, hardware
delivery timing, independent memory-order proofs and RCU remain open.

## Competing workers

With `--workers`, [HIA](../src/x86_smp_workers_v1.inc.hepta) starts
three APs with individual IPIs. The trampoline chooses a different stack
from each CPUID and HIA verifies the corresponding APIC ID. All four
participants publish readiness once before entering the shared ring.
IDs 0 and 1 each submit 2048 distinct tokens. IDs 2 and 3 each consume
2048 tokens. The independent per-token words initially contain zero.
A producer must install the matching ticket before publishing work.
Each consumer must atomically replace the original ticket with its own
ID and ticket. There is no prescribed winner for a particular ticket.

The [recorded contention suite](../validation/x86-smp-workers-20261226/summary.json)
checks all 4096 identities, the exact counts for each consumer, all queue
turns and slots, the ready flags, padding and CPU results in each run.
The two refusal images cover wrong role and wrong span. The previous
two-CPU ELF identities and archive replay remain unchanged.

```sh
python3 -I -S -B tests/test_x86_smp_exchange.py --workers \
  --compiler "$K" --qemu "$Q" --output build/workers
python3 -I -S -B tests/test_x86_smp_exchange.py --workers \
  --compiler "$K" --qemu "$Q" --output validation/x86-smp-workers-20261226 --replay
```

These runs check work transfer on fixed CPU assignments. Scheduler
placement, wakeups, interrupt delivery during operations and task context
switching are independent requirements.
