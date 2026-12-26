# First IPI after a complete idle window

The [normal four-CPU profile](x86-smp-pool-return-owner.md) exercises
normal deliveries and a negative control that withholds all IPIs.
This profile holds the first two LAPIC starts long enough to test
successful delivery after one or more idle retries. It keeps the same
two queues, task lifetimes, callback logic, interrupt descriptors and counted-completion schedule.

## How the delay is observed

The [HIA wait routine](../src/x86_pool_delayed_ipi_v1.inc.hepta) retains
the single probe and eight windows of up to ten million polls each.
Only the first wait on each worker announces a retry. The worker must
still see the old count after the required complete windows. It then
publishes the window index to word 244 of its CPU region with an
atomic compare-exchange. This word lies between the idle records and
the interrupt descriptor table.

| Worker | Full windows before publication | Timer CPU | Marker after consumption |
| --- | ---: | --- | ---: |
| AP1 | 1 | BSP | 0x400600 |
| AP2 | 2 | AP3 | 0x406600 |

The timer CPU polls its partner's word before its first timer arm,
while its own interrupts are disabled. It can replace only its exact
threshold with the timer region address. A foreign nonzero value or
80 million failed polls causes the arm to fail. The original HIA
timer path then starts the LAPIC, resolves a pending wait, posts the
mailbox and sends the IPI. Rearming within a timer callback uses the
existing timer helper and does not repeat the delay.

The [verifier](../tests/test_x86_smp_pool_delayed_ipi.py) rebuilds the
normal image first. It changes only the wait routine in the interrupt
program, links the same objects around it and checks the observer
addresses. The interruptible window contains no calls. The interrupted
stack depth is 3,472 bytes. With 160 bytes of saved state and a
15,336-byte callback bound, the combined bound is 18,968 bytes and
46,440 bytes remain above the controller guard. The deepest sampled
task suspension still leaves 15,288 bytes above its guard.

## Measured scope

Three PC and three Q35 MTTCG cold boots produced 12 delayed first
deliveries. In every run AP1 received its first IPI in the second
full-size window and AP2 received it in the third. Across 864 switches the verifier matched all
402 local timers, 114 early rearms, 288 IPIs, 288 return claims and
144 releases. Both raw and packed replay passed. The verifier refused
67,420 modified observations and logs, including an absent marker, an
unconsumed threshold, the other sender's marker and a reduced window
count with a repaired check word on each worker.

This delay is deterministic in poll counts. Host scheduling still affects
elapsed wall time. The test exercises bounded interruptible controller
waits with cooperative task switches and a fixed CPU pairing. It gives
no latency bound or general Linux scheduling qualification.

~~~sh
function verify_delayed_ipi() {
    python3 -IB tests/test_x86_smp_pool_delayed_ipi.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" "$@"
}
verify_delayed_ipi --output build/delayed
verify_delayed_ipi --output build/delayed --replay --pack build/delayed-archive
verify_delayed_ipi --output validation/x86-smp-pool-delayed-ipi-20261226 --replay
~~~
