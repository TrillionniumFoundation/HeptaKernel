# Weighted CPL3 service on two local APIC timers

The [new policy](../src/x86_smp_user_weighted_v1.inc.hepta) is part
of each AP's native HIA timer callback. The [composer](../tools/compose_x86_smp_user_weighted.py)
starts from the existing SMP user scheduler. It inserts the policy
after the interrupt, CPU, frame and current address-space checks and
before committing a task switch. The [guest test](../tests/test_x86_smp_user_weighted.py)
also runs the previous [four-CPU kernel dispatch](x86-smp-user-fair.md)
after both APs return to the kernel. This is a distinct bootable
profile. The prior images remain unchanged.

## Scheduling rule

AP1 gives user tasks A and B nice values 0 and 10, respectively. AP2
reverses them. Their weights are 1024 and 110. A starts first on
both CPUs. Each local APIC timer delivery counts one service unit
for the interrupted task. Service units count deliveries, independent
of actual elapsed time. In particular the first timer interval has
a longer reload than subsequent intervals in this fixture.

For two continuously runnable tasks the lower virtual score is the
only eligible score strictly below the weighted mean. When scores
are equal both tasks are eligible, so prefer the earlier one-unit
virtual deadline. HIA compares service counts multiplied by the
other task's weight and prefers the larger weight at a tie. After
three consecutive service units it selects the other task even if
the weighted choice would retain the owner. This bounds the wait and
reduces the disparity in effective service.

The callback checks the live ticket against CPU, slot and current
generation. If a task keeps the CPU, the original timer completion
and acknowledgement code rearms the timer and returns that task's
interrupted frame. Its owner ticket, address space and switch count
stay unchanged. An owner change follows the existing release, ready
claim, frame copy, root installation and timer completion path. After
64 such changes per AP the original terminal path runs. The final
return to A lets it observe the stop flag and retire the pair.

Each AP has a separate 2,048-byte observation array. The first word
contains the latest state. Up to 128 following words each record
one timer decision with one byte each for A service, B service,
consecutive retained grants and number of actual owner changes. Bit
32 marks a forced wait override. The bounded counts keep the integer
products below 2^18. Every unused word must remain zero.

## Checks

The [trace checker](../tests/x86_smp_weighted_trace.py) implements the
two-task rule independently using exact rational means and deadlines.
It requires every delivered vector and task tag in order, the AP's
own root, descriptor tables, flags, stack and registers, consecutive
global event numbers, overlapping AP schedules and exactly one
terminal event per AP. Each task must make visible progress on at
least half its samples. Its most recent interrupted frame, even after
consecutive service, is compared with the saved task frame. User
counters, private stack and data values, ready tickets and page tables
are checked separately. The [campaign](../tests/x86_smp_weighted_campaign.py)
carries forward the original kernel, exit, release, rejoin and
post-user task checks. The HIA source and native AP objects are
pinned and each object is compiled twice.

## Results and limits

Each boot produces a 607,728-byte observation and a QEMU interrupt
trace. PC and Q35 each completed three fresh boots with four TCG
threads. Both raw and packed replay rebuilt and verified the images.

| Observation | AP1 per boot | AP2 per boot | Six boots combined |
| --- | ---: | ---: | ---: |
| CPL3 timer deliveries | 126 | 128 | 1,524 |
| Actual owner and root changes | 64 | 64 | 768 |
| Current task retained | 62 | 64 | 756 |
| Nice 0 service units | 94 | 96 | 1,140 |
| Nice 10 service units | 32 | 32 | 384 |
| Forced changes at the wait limit | 31 | 32 | 378 |

AP1 samples A 94 times and B 32 times. AP2 samples A 32 times
and B 96 times. The initial A grant and the stop after returning
to A explain the unequal totals. The six boots also retired 24 user
tasks and recorded 144 released private pages. The first capture
on each board rejected single-word mutations across the policy records
for 1,024 checks in addition to the earlier trace and state controls.
The controller callback and saved frame require at most 6,200 bytes
from each AP's 65,536-byte interrupt stack, leaving 59,336 bytes.

The CPL3 phase has two fixed runnable tasks per AP with fixed nice
levels. The simplified two-task calculation, delivery-based accounting,
three-interval bound and fixed stop are experimental policy choices.
There is no user-task migration, timed sleep, general Linux fair
scheduler acceptance or claim of proportional wall-clock shares.

## Reproduction

Use the same pinned toolchain and input bundles as the
[four-CPU profile](x86-smp-user-fair.md). The numeric compiler is
also needed for the final kernel phase.

~~~sh
export HIA_DISJOINT
function run_profile() {
    local suite="$1"
    shift
    python3 -IB "tests/test_x86_smp_user_${suite}.py" \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_profile fair --output validation/x86-smp-user-fair-20261226 --replay
run_profile weighted --output build/user-weighted
run_profile weighted --output build/user-weighted --replay --pack build/user-weighted-pack
run_profile weighted --output validation/x86-smp-user-weighted-20261226 --replay
~~~
