# AP-local CPL3 deadline wake

The [timed policy](../src/x86_smp_user_timed_v1.inc.hepta) extends
the [weighted callback](x86-smp-user-weighted.md) with a one-shot
eligibility delay on each AP. The [guest test](../tests/test_x86_smp_user_timed.py)
uses the same ready tickets, user frames, timer sources, retirement,
release and post-user kernel paths. The HIA callback still runs on
actual local APIC timer interrupts while executing CPL3 tasks.

## Sequence

Task A starts on each AP. Its first timer interrupt installs a wake
deadline of local delivery 7 and saves the task on a real switch to
B. The AP's HIA policy withholds A during the next six service
intervals. Its saved frame and ready ticket remain in the AP's
private scheduling domain. The policy suppresses A at selection time,
without consuming or reissuing its ready ticket while ineligible.
Time in that state is excluded from runnable waiting age.

At delivery 7 the callback records a wake and admits A back into
weighted competition. A wake allows service when the weighted policy
or wait limit selects the task. It does not force immediate dispatch.
In the 64-bit decision history, bits 33 through 40 store the pending
deadline, and bit 41 records expiry. The callback checks the previous
deadline, interrupted owner and actual CPU ticket before each change.

| Observation | AP1 | AP2 |
| --- | ---: | ---: |
| A nice level | 0 | 10 |
| B nice level | 10 | 0 |
| Deadline delivery | 7 | 7 |
| First timer sample of A after wake | 8 | 11 |
| Service counts A and B | 94 and 37 | 32 and 102 |
| Timer samples | 131 | 134 |
| Owner changes | 64 | 64 |

The [independent reference](../tests/test_x86_smp_user_timed.py)
constructs a runnable set at every timer event, computes its rational
mean and chooses the earliest eligible deadline. It checks all
register samples through the shared [AP trace verifier](../tests/x86_smp_weighted_trace.py).
A must be absent on both APs from samples 2 through 7. On AP1 its
weighted score permits immediate service at expiry. On AP2 its
first post-wake sample follows three more B intervals.

## Coverage

PC and Q35 each ran three fresh four-CPU boots. Raw and packed replay
verified 1,590 CPL3 timer deliveries, 768 changes of owner and root,
822 same-task continuations, 12 timer wakes and 12 returns to the
awakened tasks. Existing checks still cover 24 user task retirements,
144 private pages released and 1,536 subsequent native stack switches
in the four-CPU weighted kernel phase. The first capture per board
rejected all 1,024 single-word alterations across the two AP history
arrays. Each AP's bounded interrupt stack usage was 6,200 bytes
with 59,336 bytes remaining.

The first interrupt is the policy-defined sleep trigger. There is
no user system call or general timer queue here. Deadlines count
AP-local interrupts. The time in nanoseconds varies. Each user task stays
on its original AP. The model does not claim general POSIX sleep
semantics, Linux scheduler equivalence or support for concurrent
cancellation.

## Reproduction

Use the same pinned tools as the previous weighted guest.

~~~sh
export HIA_DISJOINT
function run_timed_user() {
    python3 -IB tests/test_x86_smp_user_timed.py \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_timed_user --output build/user-timed
run_timed_user --output build/user-timed --replay --pack build/user-timed-pack
run_timed_user --output validation/x86-smp-user-timed-20261226 --replay
~~~
