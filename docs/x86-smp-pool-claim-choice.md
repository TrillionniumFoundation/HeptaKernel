# A single HIA claim from the worker's task list

The [HIA choice operation](../src/x86_pool_claim_choice_v1.inc.hepta)
takes the pool address, pool length, worker CPU, lease array address,
count and controller stack witness. Its caller supplies a read-only
array of at most 64 leases from this worker's own controller stack.
The caller owns and keeps the array stable through the call. All
elements must be in ascending slot order. This allows one bounded
pass to verify uniqueness.

Both ends of the array must fit above the controller guard. The
operation checks the full list, including the entries that follow
the matching lease. Active slots require the exact owner generation
and an empty retirement receipt. A retired task may remain in the
list until its peer acknowledges it. Its terminal ticket must have
the same task and CPU identity and a generation at least that of the
lease. A released slot, a reused slot with an old lease, an omission
of the selected task, or a duplicate entry invalidates the choice.

The [composer](../tools/compose_x86_pool_claim_choice.py) uses the
existing pending-ticket and active-lease checks. Only an exact match
can reach the original one-shot receipt consumer. The final consume
revalidates the suspended context and competes on the existing
atomic receipt. A normal refusal returns zero. The consumer's all-ones
fault remains distinct.

| Result bits | Meaning |
| --- | --- |
| 0–15 | Incoming saved SP relative to the selected 32 KiB slot |
| 16–23 | One-based array position |
| 24–62 | Wait generation minus the initial lease generation |
| 63 | Clear on success |

The selected stack occupies bytes 8,192 through 24,575 of its slot.
The [guest observer](../tests/fixtures/x86_pool_claim_choice/observe.inc.c)
decodes the offset, checks it against the pending receipt, and switches
to the selected stack. The task index and visit come directly from
the HIA result. The older standalone query and claim exports do not
appear in this guest's controller.

## Evidence

The [host test](../tests/test_x86_pool_claim_choice.py) compared 218
complete post-claim allocations to independent calls of the previous
query and claim operations on the same addresses. It covered arrays
of 1, 2, 4 and 64 leases, CPU 63, 64 waits on one lease, 67 selections
with a retired peer, and 71 subsequent releases. Exactly one thread
won each of 14 eight-thread claim races. Another 2,323 rejected
operations left the entire allocation unchanged.

The [PC and Q35 guest](../tests/test_x86_smp_pool_claim_choice.py)
retains the [tick-qualified LAPIC callback](x86-smp-pool-signal-at.md).
Six MTTCG cold boots yielded 288 HIA choices from 288 directed IPIs.
Each choice followed rejection of a duplicate lease, an earlier and
later generation, an unaligned witness, an unaligned list and a zero
count. Each also refused a second claim. The verifier recovered the
position, generation and offset from the independently checked
leases, timer records and stack frames.

The six captures covered 54 completions, 234 timeouts, 864 switches
and 144 stack releases. Raw replay and packed replay verified all
six. The verifier rejected 68,376 modified captures and logs.

| Stack path | Bound in bytes | Remaining bytes above guard |
| --- | ---: | ---: |
| Roster choice | 11,272 | 54,136 |
| Early retirement probe | 7,992 | 57,416 |
| Task submission | 13,896 | 51,512 |
| Timer or IPI | 18,312 | 47,096 |
| Deepest sampled task suspension | 968 | 15,288 |

The guest exercises two tasks per worker and two waits per task.
The wider list and larger generation distances are host coverage.
The controller remains cooperative and the CPU pairs are fixed.

~~~sh
python3 -IB tests/test_x86_pool_claim_choice.py --compiler "$K"
function verify_claim_choice() {
    python3 -IB tests/test_x86_smp_pool_claim_choice.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" "$@"
}
verify_claim_choice --output build/claim-choice
verify_claim_choice --output build/claim-choice --replay --pack build/claim-choice-archive
verify_claim_choice --output validation/x86-smp-pool-claim-choice-20261226 --replay
~~~
