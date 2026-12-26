# Counted completion versus PIT timeout in a four-CPU guest

The [guest test](../tests/test_x86_smp_pool_completion.py) links the
[HIA completion arbiter](x86-pool-completion-v1.md), pool, dispatch
and PIT channel 2 objects. The timer object contributes the pulse
function only. The executable is checked for direct calls to its
independent arm and fire paths. Each outcome must go through the
arbiter.

CPUs 0 and 2 execute tasks on separate slots and yield through nested
calls. Their [controllers](../tests/fixtures/x86_pool_completion/complete.inc.c)
open a fresh completion epoch and park the suspended tasks.
CPUs 1 and 3 resolve the two waits, with CPU 1 also polling the
emulated PIT. The fixture repeats six cases over 24 rounds.

| Case | Required behavior |
| --- | --- |
| Two credits before registration | Consume one and retain one |
| Credit posted at the deadline | Completion takes priority |
| Post after timeout | Preserve a credit without a second wake |
| All-complete | Keep the saturated count |
| Credit before expiry | Resolve without a clock pulse |
| Concurrent post and due check | Correlate sender result, winning outcome and exact remaining count |

Each resolution removes the waiter and disarms its timer. A repeated
resolution must refuse. Once both paired controllers finish, the
owners resume at their suspended SPs and retire. The model checks
the exact result, remaining credit, final completion rows, task frame
pointers, register observations and final pool state. It accepts
variable timing for the PIT samples and the concurrent winner.

## Captures

Six fresh PC and Q35 MTTCG boots yielded 195 completion wins and
93 timeouts. The 48 concurrent trials produced three completion wins
and 45 timeouts. Other schedules may give different results. There
were 72 observed PIT expirations, 288 task resumptions, 1,152 actual
switches and 288 peer releases. A maximum sampled suspension depth
of 1,000 bytes left 15,256 bytes above the low canary. Raw and
packed replay each rejected 25,455 modified captures.

~~~sh
function check_pool_completion_guest() {
    python3 -IB tests/test_x86_smp_pool_completion.py --compiler "$K" \
        --switch-object "$SWITCH" --qemu "$QEMU" "$@"
}
check_pool_completion_guest --output build/completion-fresh
check_pool_completion_guest --output build/completion-fresh --replay --pack build/completion-pack
check_pool_completion_guest --output validation/x86-smp-pool-completion-20261226 --replay
~~~

The fixture uses one waiter per slot, explicit producer quiescence
and cooperative scheduling. Channel 2 is polled with interrupts
disabled. The test neither delivers IRQ0 nor changes the default runtime.
