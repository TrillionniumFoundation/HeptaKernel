# Directed reschedule IPIs for the four-CPU stack pool

The [guest](../tests/test_x86_smp_pool_ipi.py) connects the
[BSP IRQ0 experiment](x86-smp-pool-irq.md) to directed xAPIC interrupts.
AP 1 and AP 2 now claim their resumed tickets and select their saved
stack pointers **inside their own interrupt callbacks**. AP 3 arbitrates
the second task's timeout inside another callback. The controller
resumes each task with the selected address after interrupt return.

## Delivery order and ownership

The [composer](../tools/compose_x86_pool_ipi.py) emits one HIA program
for the BSP and another for the APs. Both use the pinned integer gate
from [the IRQ clock](x86-irqclock.md). Each CPU has a separate IDT, GS
callback word, callback entry, event area and 64 KiB controller stack.
The trusted [fixture](../tests/fixtures/x86_pool_ipi/ipi.inc.c)
supplies the linked gate and receiver addresses. The HIA installer
checks the CPU number, physical APIC ID, AP status, interrupt mask and
text range. It enables the software APIC and checks the priority
register. The fixture also exercises mismatched CPUs, zero addresses,
out-of-range and out-of-order wait rounds before accepting a delivery.

Each round begins after both tasks have parked. AP 1 has a completion
credit on even rounds. Both deadlines expire at the next tick.

| CPU | Vector | Work inside the HIA callback | Sends to |
| --- | --- | --- | --- |
| BSP | 0x20 | Advance shared clock, resolve task 1, mask IRQ0, acknowledge PIC, publish tick | AP 1 |
| AP 1 | 0x31 | Claim task 1 and select its inactive SP | AP 3 |
| AP 3 | 0x33 | Resolve task 2 against the published clock | AP 2 |
| AP 2 | 0x32 | Claim task 2 and select its inactive SP | End of chain |

The [BSP send block](../src/x86_pool_ipi_bsp_v1.inc.hepta) issues an
IPI after publication. The [AP handlers](../src/x86_pool_ipi_v1.inc.hepta)
validate the physical APIC ID, supervisor stack interval, IF, vector's
ISR bit, CPU-local round and shared clock. The resolver and dispatcher
use the existing pool, ready-set and stack-table operations. Each AP
records the interrupted frame, writes EOI, checks the ISR bit cleared,
and advances its local count exactly once before forwarding. Senders
check ICR delivery status before and after writing the destination and
command. This is a fixed QEMU xAPIC setup with immediate ICR acceptance.

The gate restores the interrupted idle frame. After the controllers
synchronize, the first task's saved SP on each owner must equal its
callback's selection. The controller passes that selection to the
existing HIA switch primitive. Stale and duplicate claims must fail.
The usual nested-call and callee-save observations, terminal generations,
peer acknowledgements, scrubs and stale release refusals remain active.

## Evidence and limits

Three cold boots on each of PC and Q35 with four MTTCG CPUs delivered
144 IRQ0s and 432 directed IPIs. The 288 callback selections led to
288 actual task resumes. The campaign recorded 1,152 switches in all,
72 completion wins, 216 timeouts, 288 terminal releases and 276 refused
old releases. Both raw and packed replay passed. On the first run per
board the verifier rejected 50,932 modified captures or logs in total.

Every 203,584-byte capture is matched to the numbered QEMU external
interrupt trace. The verifier checks the order, vector numbers, GS,
IDT, CR3, IF, mode, linked idle-loop instruction boundaries, per-CPU
interrupted RSP, frame and saved flags. RF occurred on all 576 saved
frames. Independent reconstruction checks the entire captured state,
including every selected SP, register sentinel and guard.

| CPU | Idle depth | HIA callback bound | Total with 160-byte frame | Bytes above 128-byte canary |
| --- | ---: | ---: | ---: | ---: |
| BSP | 2,976 | 9,912 | 13,048 | 52,360 |
| AP 1 | 1,744 | 10,856 | 12,760 | 52,648 |
| AP 2 | 1,728 | 10,856 | 12,744 | 52,664 |
| AP 3 | 1,520 | 10,856 | 12,536 | 52,872 |

The per-CPU bound follows direct calls in the emitted object, including
return addresses, saved frame pointers and a transient flags push.
The deepest sampled suspended task frame was 1,000 bytes below its
16 KiB stack top, leaving 15,256 bytes above the task canary.

This guest has fixed roles, addresses, vectors and a bounded interruptible
spin loop. Each CPU services one expected vector with nested interrupts
disabled. The fixture supplies trusted entry points and zeroed descriptor
space. It does not recover from unexpected interrupts or partial hardware
setup. Other topologies, arbitrary routing, HLT idle, task preemption,
user-mode returns and production interrupt handling remain open.

## Reproduction

~~~sh
function check_pool_ipi_guest() {
    python3 -IB tests/test_x86_smp_pool_ipi.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_ipi_guest --output build/ipi-pool-fresh
check_pool_ipi_guest --output build/ipi-pool-fresh --replay --pack build/ipi-pool-pack
check_pool_ipi_guest --output validation/x86-smp-pool-ipi-20261226 --replay
~~~
