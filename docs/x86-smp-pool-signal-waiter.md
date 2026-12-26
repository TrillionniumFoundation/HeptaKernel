# HIA completion from a paired controller after task suspension

The [new operation](../src/x86_pool_signal_waiter_v1.inc.hepta)
takes the pool address and length, sender CPU, exact wait ticket and
current controller stack witness. The sender must be the worker's
paired CPU. The helper resolves the active lease, takes that lease's
completion lock and rechecks all of the following before recording a
single credit.

- The lease is active on the selected page and the wait ticket occurs
  in both the completion record and the slot.
- The ready word is parked at this generation and the publication
  history records a pending request for this ticket.
- The previous completed ticket is zero on the first wait and the
  immediately preceding generation on subsequent waits.
- The credit count is zero.

It returns the ticket on success, zero for an ordinary refusal and the
existing all-ones fault if publishing or releasing the acquired lock
fails. The [composer](../tools/compose_x86_pool_signal_waiter.py) shares
the same completion lock and mutation helpers with the timer path.
The paired event cannot accumulate credits for a future waiter. The
ordinary counted completion interface remains available separately.

## Host checks

The [host suite](../tests/test_x86_pool_signal_waiter.py) checked 199
suspensions and claims across ten lifetimes, including a 64-slot table
and a task waiting 64 times. It verified 3,463 unchanged refusals and
70 races with eight competing senders. The complete writable allocation
after each race matched a single ordinary credit post. In a further
62 two-thread races between delivery and deadline arbitration, one
observed run gave 32 completions and 30 timeouts. The split is allowed
to vary. The checks require the successful sender and selected reason
to agree, one wake and no remaining credit or pending ticket.

## Guest checks

The [four-CPU guest](../tests/test_x86_smp_pool_signal_waiter.py)
reuses the [two waits per lease](x86-smp-pool-return-owner.md) profile.
No worker preposts a credit. After the suspension barrier, the BSP
injects events for AP1 and AP3 injects events for AP2. The
[fixture](../tests/fixtures/x86_pool_signal_waiter/observe.inc.c)
chooses external stimulus times only. It attempts delivery for slot A
on the second wait in phase 1 and on the first wait in phase 3.
Before each LAPIC start, the trace records the parked ready word, both
copies of the pending ticket, pending history and zero credits. It
records the HIA sender result and the new count. A stale or future
ticket, a missing witness and an immediate duplicate all have to fail.

The existing local timer callback arbitrates the completion against
the deadline. Its directed IPI dispatches the task on the other CPU.
The test requires the complete saved frame and local state to survive
both suspensions. Three PC and three Q35 MTTCG cold boots verified
36 peer deliveries, 252 timeout wins, 402 local timers, 288 IPIs,
864 switches and 144 releases. Raw and packed replay each verified all
six observations. The verifier rejected 68,268 altered records and
logs, including the former prepost fields and the new paired traces.

The native sender call tree plus controller frames is 7,208 bytes,
leaving 58,200 bytes above the guard. IRQ, post-return claim and deepest
sampled task suspension retain 47,752, 56,648 and 15,288 bytes of
headroom. The guest controls completion timing between a suspension
barrier and the LAPIC start. The concurrent signal-versus-timeout
race runs in the host suite. Neither establishes scheduler coverage
outside this bounded CPU and stack configuration.

~~~sh
python3 -IB tests/test_x86_pool_signal_waiter.py --compiler "$K"
function verify_peer_signal() {
    python3 -IB tests/test_x86_smp_pool_signal_waiter.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" "$@"
}
verify_peer_signal --output build/peer-signal
verify_peer_signal --output build/peer-signal --replay --pack build/peer-signal-archive
verify_peer_signal --output validation/x86-smp-pool-signal-waiter-20261226 --replay
~~~
