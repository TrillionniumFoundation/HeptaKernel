# Resuming a parked task after repeated local APIC interrupts

The [guest](../tests/test_x86_smp_pool_lapic_wait.py) tests deadlines
of one, two and three timer deliveries. The [two-timer guest](x86-smp-pool-lapic.md)
uses a shared round counter. This experiment gives each resolver and
its paired owner their own clock so either pair can progress while the
other is still waiting.

## Paired clock and deadline

The [composer](../tools/compose_x86_pool_lapic_wait.py) binds the same
[clock address calculation](../src/x86_pool_pair_clock_v1.inc.hepta)
to the arm path, the completion resolver and the interrupt observations.
After validation of the controller identity, each pair uses pool header
word `2 + (cpu >> 1)`. Up to 32 clock words fit before the completion
table at index 128. Only the timer CPU advances its pair's clock.

The [native host suite](../tests/test_x86_pool_pair_clock.py) exercises
all 64 CPU indices and 64 task slots across 128 leases. It makes every
unrelated clock appear overdue, then tries the correct pair one tick
early, the wrong peer, and an immediate task claim. It also attempts
a second resolution after the first success. All 640 refusals preserved
the complete allocation byte for byte. Of 128 winners, 26 took an
early completion and 102 reached timeout. Cases included a 65,535-tick
delay, 42 wrapping deadlines and 32 deadlines exactly equal to zero.

## Timer rearm

The [observer](../tests/fixtures/x86_pool_lapic_wait/timer.inc.c)
arms deadlines in the repeating sequence 3, 2, 1 for AP 1 and 1, 2, 3
for AP 2. AP 1 also has a preposted credit on even rounds. The tasks
remain on their own stacks and parked while the CPUs idle. The local
timer callbacks run on the controller stacks.

1. On each local timer interrupt [HIA](../src/x86_pool_lapic_rearm_v1.inc.hepta)
   checks the one-shot LVT, divisor, initial count and zero current
   count, masks the LVT and advances the local clock once. The callback
   calls the same generation-checked completion resolver for every shot.
2. A zero result permits another shot only with the original waiter
   tag, parked ready word, future deadline and room in the three-shot
   budget. HIA records the early refusal, writes EOI, confirms that
   the ISR cleared and [rearms](../src/x86_pool_lapic_wait_v1.inc.hepta)
   before returning to the original interrupted idle frame. The mailbox
   stays pending. No IPI is sent at this point.
3. A completion or expiry records the terminal shot and promotes the
   pending request. Only then may the resolver signal the owner. Each
   receiver must see one IPI, claim the next generation and select
   the suspended SP. The existing switch primitive resumes the task
   after interrupt return.

The verifier derives the expected shot counts independently from the
delay and credit sequences. Each timer has space for 64 deliveries
per boot. Two fixed records per shot capture the clock, initial count,
vector, masked LVT, resolver result, interrupted frame, instruction
pointer and flags. The verifier reconstructs every captured word and
checks all QEMU interrupts against the linked idle instructions, stack,
descriptors, privilege and order. The two deliverers may interleave
freely. Each IPI must follow its own final timer delivery.

## Evidence

Six fresh PC and Q35 boots under four-CPU MTTCG produced 504 local
timer interrupts, 216 successful rearms, 288 IPIs, 288 callback
selections and 1,152 actual switches. There were 216 timeout wins
and 72 completion wins. Of those completions, 48 arrived strictly
before the deadline. Every boot consumed 36 BSP shots and 48 AP 3
shots. Both raw and packed replay passed. The verifier rejected
50,958 modified observations or logs.

| CPU | Idle depth | Callback bound | Total including frame | Bytes above canary |
| --- | ---: | ---: | ---: | ---: |
| 0 and 3 | 1,680 | 11,976 | 13,816 | 51,592 |
| 1 | 1,872 | 11,976 | 14,008 | 51,400 |
| 2 | 1,888 | 11,976 | 14,024 | 51,384 |

The deepest sampled suspended task frame was 1,000 bytes below the
stack top, leaving 15,256 bytes above its guard.

## Reproduction and limits

~~~sh
python3 -IB tests/test_x86_pool_pair_clock.py --compiler "$K"
function check_lapic_wait() {
    python3 -IB tests/test_x86_smp_pool_lapic_wait.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_lapic_wait --output build/lapic-wait-fresh
check_lapic_wait --output build/lapic-wait-fresh --replay --pack build/lapic-wait-pack
check_lapic_wait --output validation/x86-smp-pool-lapic-wait-20261226 --replay
~~~

The guest uses fixed local APIC routes, paired processors, one active
request per pair, short nonwrapping clocks and a barrier before reusing
the slots. The native wrap tests cover the pair-clock deadline logic
only. The guest's bounded retry check assumes nonwrapping deadlines.
The experiment does not calibrate elapsed time, preempt running tasks
or qualify nested interrupt delivery.
