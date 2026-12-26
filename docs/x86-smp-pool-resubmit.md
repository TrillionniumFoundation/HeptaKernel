# Multiple interrupt-driven waits on one live kernel stack

The [guest](../tests/test_x86_smp_pool_resubmit.py) retains each active
stack through two local-timer waits and two directed reschedule IPIs.
The task executes three times before its owner retires it. Both saved
stack pointers, nested locals, six callee-saved registers and marker
updates have to match across the two resumptions.

## Lease and wait generation

The [submission operation](../src/x86_pool_resubmit_v1.inc.hepta)
takes the initial lease and the current wait ticket separately.
The lease identifies the pool allocation and the completion epoch.
The wait ticket advances at each suspension. The first submission
accepts a fresh slot as in [single submission](x86-smp-pool-submit.md).
A later submission additionally requires the immediately preceding
ticket's exact acknowledgement, including CPU and task identity.
A missing, pending, mismatched or skipped predecessor refuses before
the stack changes. The history and lane use the same staging and
publication order as the single-submission path.

The [composer](../tools/compose_x86_pool_resubmit.py) calls the
[active lease reader](../src/x86_pool_active_lease_v1.inc.hepta) from
both the timer resolver and the IPI dispatcher. Each read checks
the controller, role, slot, owner and active tag. The slot generation
must not exceed the request generation. The resolver still validates
the registered waiter and deadline. The dispatcher still validates
the precise next-generation ready word and stack row.

For initial generation g the first visit parks g. The first IPI claims
g+1 and selects the first suspended SP. The second visit parks g+1
without reopening the completion epoch. The second IPI claims g+2
and selects the second suspended SP. Only the third visit may retire
the lease. The peer must acknowledge g+2 before releasing the stack.
The [observer](../tests/fixtures/x86_pool_resubmit/observe.inc.c)
also submits the wrong lease and earlier ticket during the second wait.

## Evidence

The [native harness](../tests/test_x86_pool_resubmit.py) checked 260
submissions in 26 lifetimes, including two lifetimes with 64 waits each.
All successful operations matched the separate registration and
mailbox calls byte for byte. All 3,337 negative operations preserved
the full allocation.

Six fresh PC and Q35 boots under four-CPU MTTCG recorded 144 leases,
288 submissions including 144 second waits, 504 local timer interrupts,
216 rearms, 288 reschedule IPIs, 864 switches and 144 releases.
There were 144 wrong-lease and 144 earlier-ticket refusals on second
waits. Raw and packed replay passed, including 50,958 modified log or
capture refusals. The [round driver](../tests/fixtures/x86_pool_resubmit/rounds.inc.c)
uses two report rows per lease. The unused fourth visit must stay zero.

The first pilot comparison exposed a reference model error. Stack
high-water marks persist per CPU within each slot across release.
The model initially reset them at each lease. Carrying the independently
calculated maxima forward removed all 39 differences in both saved
pilot captures. The six reported boots were collected after that fix.

| Controller | Submission bound | Interrupt bound | Minimum bytes above guard |
| --- | ---: | ---: | ---: |
| CPU 0 and 3 | — | 13,880 | 51,528 |
| CPU 1 | 14,056 | 14,088 | 51,320 |
| CPU 2 | 14,072 | 14,104 | 51,304 |

Task suspension depths were 440, 632, 824 and 1,016 bytes. The deepest
sample left 15,240 bytes above the 128-byte guard. These measurements
cover fixed controller roles and cooperative returns after the hardware
interrupts. Running-task preemption, migration during a lease and nested
interrupts remain open.

## Reproduction

~~~sh
python3 -IB tests/test_x86_pool_resubmit.py --compiler "$K"
function check_pool_resubmit() {
    python3 -IB tests/test_x86_smp_pool_resubmit.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_resubmit --output build/pool-resubmit-fresh
check_pool_resubmit --output build/pool-resubmit-fresh --replay --pack build/pool-resubmit-pack
check_pool_resubmit --output validation/x86-smp-pool-resubmit-20261226 --replay
~~~
