# Original default PMM opt-in ABI: BSP PIT query under SMP contention

This independent qualification composes the original six-word default native
allocator ABI with the previous actual two-CPU metadata fixture and fixed BSP
PIT interrupt transport. The AP remains interrupt-disabled. The IRQ observer
does nothing to allocator metadata except verify bytes and submit a read-only
legacy query through the actual serialized wrapper. It performs no physical
publication, mapping edit or TLB operation. The original boot, allocator,
HIA owner, bridge, default build, and prior test sources are unchanged.

The IRQ must have interrupted an address in the exact original 52,610-byte
native core machine text. The linker interval is checked against every byte
of this original object and the runner verifies the actual relative IRQ
observer and nested wrapper calls. At that point the interrupted BSP must
hold its own generation/CPU token and the same state address and extent.
A query through the same six-word ABI must return transport BUSY while
request, reply and guard words, all 8,256 state bytes, and the complete
40-byte guarded owner descriptor remain unchanged. IRQs outside that exact
core interval are counted but cannot receive the nested BUSY credit.
The actual interrupt return permits the suspended default operation to finish.

```sh
python3 -I -S -B tests/default_pmm_serialized_irq_qemu.py \
  --core-compiler /path/to/native-compiler \
  --kernel-compiler-dir /path/to/qualified-kernel-compiler \
  --qemu /path/to/capsule/run-qemu \
  --qemu-binary /path/to/capsule/usr/bin/qemu-system-x86_64 \
  --output /path/to/new-output
```

The actual [receipt](evidence/default-pmm-serialized-irq-actual.json) records
two independent PC/Q35 guests, 2,913 hardware PIT interrupts, 1,490 exact
core interruptions and 1,490 nested actual BUSY refusals, with every state
and owner snapshot unchanged. Each guest still completes 389 original
accepted operations, 128 paired two-page claims/releases, 128 double-free
refusals, one full 8,256-byte partial-double-free rollback, 196 full checks
and both CPUs' four true stack guard faults. The original-size 256KiB stack
has 233,440 untouched low bytes on BSP and 245,552 on AP, with the complete
4KiB caller reserve verified. Scheduling-dependent counts are observations,
not throughput estimates.

Fourteen actual PC/Q35 fault guests reject: missed SIPI, wrong AP identity,
missing AP guard, native no-store acquisition, wrong release extent, masked
PIT and deliberately corrupted IRQ reply. The first full run retained an
actual no-store rejection at IRQ ownership check 90 rather than release
status check 62, causing the initial runner to stop. The full rerun accepts
either independently checked failure path for that mutant only, both exit35
and exact failure markers. In the final run both paths actually occur.
No missing interrupt or unexpected result can pass.

This scope is the original foundation-sized two-CPU synthetic metadata
guest, not the production Linux allocator or physical SMP. Default IRQ
policy beyond this explicitly BUSY-only query, caller migration/preemption,
physical frame lifetime, applicable TLB coherence, real Linux adoption and
whole-system release remain HOLD.
