# PIT-driven cross-CPU task resumption

This [guest](../tests/test_x86_smp_pool_deadline.py) runs two
independent suspended tasks under four fixed CPU controllers. Both
arms use the [HIA deadline object](x86-pool-deadline-v1.md). The
clock advances on observed PIT channel 2 expirations. There is no
host time injection, interrupt delivery or preemption.

## Roles

| CPU | Work |
| --- | --- |
| 0 | Dispatch slot 1, suspend, resume at the saved SP and retire |
| 1 | Poll PIT channel 2, advance the shared HIA clock and fire slot 1 |
| 2 | Dispatch slot 2, suspend, resume at the saved SP and retire |
| 3 | Observe CPU 1's shared clock through HIA and fire slot 2 |

Every round begins after the previous peer reclamation. The owners
yield through nested calls, arm deadlines for one or two ticks and
confirm that an early dispatch fails. A barrier keeps both slots
parked before the timer phase. CPU 1 attempts an immediate fire before
the first tick and again after one tick of a two-tick wait. Each
premature attempt must refuse. CPU 3 cannot advance this clock. Its
bounded HIA wait observes the shared clock and signals the other
parked generation. Both owners resume after a second barrier. Each
paired controller subsequently confirms and reclaims its slot.

The [observer](../tests/fixtures/x86_pool_deadline/deadline.inc.c)
records every successful pulse's low sample count. The verifier
checks the programmed PIT I/O instructions, bounds those samples
and reconstructs the deadline sequence, armed and cleared timer
metadata, exact peer tickets, stack pointers, saved register frames,
locals, CPU peaks, ready words and final pool contents. The clock
starts three ticks before wrap, reaches zero during round two and
ends at 33 after 36 successful pulses per boot.

## Captures

Six fresh PC and Q35 MTTCG boots delivered 216 PIT one-shots.
Observed low sample counts ranged from 1,073 to 3,594. CPU 1
fired 144 slot 1 deadlines. CPU 3 fired 144 slot 2 deadlines
observing CPU 1's clock. These 288 resumptions completed 1,152
actual switches, 288 retirements and 288 peer releases. The
original raw files and their packed archive both passed replay.

The deepest sampled suspended task frame used 1,000 bytes of a
16 KiB stack, leaving 15,256 bytes above the low 128-byte canary.
Every host verification also rejected 25,455 altered captures,
including exhausted, missing and extraneous PIT sample counts.

~~~sh
function check_pool_deadline_guest() {
    python3 -IB tests/test_x86_smp_pool_deadline.py --compiler "$K" \
        --switch-object "$SWITCH" --qemu "$QEMU" "$@"
}
check_pool_deadline_guest --output build/timer-fresh
check_pool_deadline_guest --output build/timer-fresh --replay --pack build/timer-pack
check_pool_deadline_guest --output validation/x86-smp-pool-deadline-20261226 --replay
~~~

The PIT is the emulated hardware of the PC or Q35 guest. Its sample
counts depend on guest timing. If no low sample precedes expiration,
the native observer refuses to advance the clock. A logical tick
represents a completed one-shot and has no wall-clock latency
guarantee. This experiment keeps interrupts disabled, uses no user
IRQ fixture and leaves the default runtime unchanged.
