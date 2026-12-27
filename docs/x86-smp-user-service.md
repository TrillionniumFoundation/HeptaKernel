# Task service accounting across a CPL3 round trip

The [service guest](../tests/test_x86_smp_user_service.py) keeps
each B job's nice value and cumulative CPU service when it moves
to another AP. It builds on the [peer transfer](x86-smp-user-peer.md),
including its ready ticket checks, two rendezvous, retained private
address spaces, instruction and register observations, return home
and final release. The two local APIC timers remain the source of
all scheduling events.

## Timing and accounting

Each CPU charges its physical timer counters to its own AP. Those
counters drive the eligibility deadline, the local event history,
and the 160-event upper bound on a single AP. The weighted decision
uses the interrupted A's service and the identified B's cumulative
service. A never migrates, so its AP sample count is also its task
count.

On the first A sample after owner changes 8 and 24, the
[callback](../tools/compose_x86_smp_user_service.py) waits for the
other AP before reading the incoming B's service. This puts the
accounting handoff before the weighted choice. At these boundaries
both B jobs have just yielded to A and have no waiting debt. If A
continues for another interval, the callback verifies both receipts
and leaves them in place. The peer can already be executing the
outgoing B by that point.

The [HIA service helper](../src/x86_smp_user_service_v1.inc.hepta)
requires a known AP history address, a switch count below 64 and a
matching current slot. It selects B's original counter, increments
it for each B sample and returns the cumulative count together
with the visit bit. Atomic compare-and-swap checks the observed
value during publication. The counter must be below 320 before
this operation, the combined limit of the two timers. The counter
word is at offset 1,600 of its original AP's history. Bits 42
through 50 in each decision record retain the service of the B job
that competed for the next interval. A 9-bit field covers 0 through
320. At most 320 times the larger weight of 1,024 fits in 19 bits.

The initial weights are 1,024 and 110 on AP1 and 110 and 1,024 on
AP2. During the visit both AP1 jobs have weight 1,024 and both AP2
jobs have weight 110. Comparison uses integer cross products. The
smaller service divided by weight is eligible. Equal scores favor
the earlier virtual deadline, followed by A on a complete tie.
The three-miss cap still overrides the weighted choice for a
runnable waiter. A's timed absence through sample 7 is excluded
from its waiting age. One delivery is one service unit, independent
of the actual wall-clock interval.

## Evidence

The independent reference uses exact rational scores, the weighted
mean of runnable virtual times and the earliest eligible deadline.
It advances each AP up to the next rendezvous, retaining two B
counters indexed by identity. The full AP history, including every
weight-dependent choice, every service receipt and the inactive
regions, must match byte for byte. The [trace verifier](../tests/x86_smp_peer_trace.py)
checks that the matching job actually ran on the expected hardware
AP with its own CR3 and registers.

| User job | Nice | Service per boot | Remote service |
| --- | ---: | ---: | ---: |
| AP1 A | 0 | 86 | 0 |
| AP1 B | 10 | 37 | 8 |
| AP2 A | 10 | 37 | 0 |
| AP2 B | 0 | 86 | 8 |

The AP1 B trajectory is 9 local, 8 remote, then 20 local samples.
AP2 B receives 18 local, 8 remote, then 60 local samples. Both
counters advance during the visit and again on return.

PC and Q35 each completed three four-CPU boots with raw and packed
replay. The six boots recorded 1,476 CPL3 timer samples, 768 changes
of owner and CR3, 708 same-task continuations, 312 wait overrides,
12 timed wakes, 24 cross-AP transfers and 96 remote samples. Each
boot also runs the prior controller retirement and release checks
followed by the kernel handoffs. Across the six boots, 48 malformed
handoff attempts were refused. Replay on each board's first capture
rejected every single-word change in the two histories, including
the transfer receipts and service counters. The combined checks
rejected 62 altered interrupt logs across those two captures. The full observation remains
640,496 bytes per boot. The AP interrupt stack bound is 8,872 bytes,
leaving 56,664 bytes free. Previous user entry, IRQ gate, user code,
stack switch, release and kernel paths retain their exact bytes.

The experiment transfers jobs at two fixed quiescent points. It
assumes fixed page tables and CPU availability. Service counts use
a common origin for all four jobs. General CPU capacity accounting,
arbitrary source and destination queues, lag rebasing, hotplug and
default boot integration remain open.

## Reproduction

Use the [peer guest's](x86-smp-user-peer.md) pinned inputs.

~~~sh
export HIA_DISJOINT
function run_service() {
    python3 -IB tests/test_x86_smp_user_service.py \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_service --output build/user-service
run_service --output build/user-service --replay --pack build/user-service-pack
run_service --output validation/x86-smp-user-service-20261226 --replay
~~~
