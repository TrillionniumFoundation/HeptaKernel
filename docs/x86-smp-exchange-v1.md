# Two-CPU HIA queue exchange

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

Only one request is outstanding at a time in this guest. Native multi-writer
stress is separate. Kernel preemption, contested migration, hardware
delivery timing, independent memory-order proofs and RCU remain open.
