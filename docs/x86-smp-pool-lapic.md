# Two local APIC timers and independent reschedule IPIs

This [four-CPU guest](../tests/test_x86_smp_pool_lapic.py) uses two
one-shot xAPIC timers in the [mailbox experiment](x86-smp-pool-mailbox.md).
CPU 0 and CPU 3 can advance the same logical tick. Each resolves its
own parked task and sends a directed IPI. There is no forwarding chain
between the two pairs.

| CPU | Vector | Event | Action in HIA |
| --- | --- | --- | --- |
| 0 | 0x30 | Local timer | Resolve CPU 1's mailbox and send IPI 0x31 |
| 1 | 0x31 | Reschedule IPI | Claim CPU 1's next ticket and select its suspended stack |
| 3 | 0x33 | Local timer | Resolve CPU 2's mailbox and send IPI 0x32 |
| 2 | 0x32 | Reschedule IPI | Claim CPU 2's next ticket and select its suspended stack |

## Operation

The [composer](../tools/compose_x86_pool_lapic.py) links one HIA
interrupt program with four distinct callback entries, the existing
mailbox transitions, completion arbitration and stack dispatch.
The [entry path](../src/x86_pool_lapic_entry_v1.inc.hepta) checks
physical APIC identity and the BSP bit, installs a per-CPU IDT and GS
callback word, and uses one interruptible bounded idle loop. The
[observer](../tests/fixtures/x86_pool_lapic/timer.inc.c) retains the
rotating stack slots and ticket-posting checks. Both owner tasks park
before the timer CPUs arm their local clocks.

CPU 0 masks both legacy PICs. The [HIA timer code](../src/x86_pool_lapic_timer_v1.inc.hepta)
programs divide code 3 and a one-shot vector on CPUs 0 and 3.
Over each four-round group the initial counts are 25,000 and 100,000,
then 100,000 and 25,000, then 62,500 on both CPUs for two rounds.
The callback verifies the local ISR and bounded round before clock
access. It reads the initial count, zero current count, unmasked
one-shot LVT and divisor, then masks the LVT and checks the readback.

Each timer compares the shared counter with its current round and
attempts to advance it by one with a locked compare-and-exchange.
One sees the old round and advances the clock. The other must see
the new value. The callback saves this observation before arbitration.
Each resolver promotes its own request, acknowledges the local APIC,
then sends to its paired owner. The receiving CPU selects and records
the task SP during interrupt handling. Resumption remains cooperative
after return to the interrupted idle controller.

## Captured run

Six fresh MTTCG boots across PC and Q35 recorded 288 local timer
deliveries and 288 IPIs. The clocks produced exactly 144 shared ticks.
CPU 0 advanced 66 and CPU 3 advanced 78. In the 72 equal-count rounds
the split was 29 and 43. In 80 rounds the QEMU log recorded both timer
entries before either IPI. These counts describe this capture. Replay
allows both legal timer orderings and requires the respective timer to
precede each IPI.

There were 288 mailbox acknowledgements, 276 slot reassignments between
lifetimes, 72 completion wins, 216 timeouts, 1,152 switches and 288
releases. Raw and packed replay passed. The verifier checks the local
clock registers, two distinct previous values per tick, exact interrupted
instructions, stacks, flags, GS, IDTs and all task evidence. It rejected
50,948 modified captures or logs, including an IPI moved before its
timer with sequence numbers repaired.

| CPU | Idle depth | Callback bound | Total with 160-byte frame | Bytes above 128-byte canary |
| --- | ---: | ---: | ---: | ---: |
| 0 and 3 | 1,648 | 11,544 | 13,352 | 52,056 |
| 1 and 2 | 1,872 | 11,544 | 13,576 | 51,832 |

The verifier derives the bound from observer frame sizes and emitted
direct calls. The deepest sampled task suspension remained 1,000 bytes,
leaving 15,256 above the task canary.

## Reproduction and limits

~~~sh
function check_pool_lapic_guest() {
    python3 -IB tests/test_x86_smp_pool_lapic.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_lapic_guest --output build/lapic-pool-fresh
check_pool_lapic_guest --output build/lapic-pool-fresh --replay --pack build/lapic-pool-pack
check_pool_lapic_guest --output validation/x86-smp-pool-lapic-20261226 --replay
~~~

This setup assumes the fixed QEMU xAPIC mapping, one expected vector
per CPU, non-nested supervisor callbacks and a barrier per round.
The counts exercise delivery and ordering. They do not calibrate elapsed
time or establish a hardware clock frequency. General clock events,
CPU hotplug, recovery from a lost timer and interruption of a running
task remain open.
