# One ascending pass to reserve an HIA task list

The [roster operation](../src/x86_pool_reserve_roster_v1.inc.hepta)
takes the pool and byte count, current CPU, destination, requested
count and a distinct stack witness. The caller owns the destination
exclusively. All words must be zero, aligned and in the usable area
of this CPU's controller stack. The operation validates the entire
array before attempting any reservation.

The [composer](../tools/compose_x86_pool_reserve_roster.py) specializes
the existing HIA reserve-one scan by stopping at the last slot. It
preserves the original eligibility test, generation limit and atomic
reservation. After a success, the next search starts after that slot.
Every slot is considered at most once. A competing release of an
earlier slot cannot disturb the returned order.

The result is the number of reserved entries. A short nonzero result
gives ownership of a prefix. Its caller must activate or cancel each
lease. The unfilled suffix remains zero. Zero means no reservations
were made. This interface does not guarantee an all-or-nothing batch.
If another writer violates destination exclusivity during publication,
the operation attempts to cancel the unpublished lease and returns
the all-ones fault. That fault is outside the supported caller contract.

## Evidence

The [host suite](../tests/test_x86_pool_reserve_roster.py) issued 241
calls across capacities of 1, 4, 17 and 64 slots. It verified 414
successful reservations against the full writable allocation, cancelled
each lease and exercised 12 contention rounds, including 64 concurrent
callers. It kept a separately held slot and an exhausted generation
unchanged. It also verified 71 unchanged refusals. Partial fills and
empty results depend on thread order.

The [guest suite](../tests/test_x86_smp_pool_reserve_roster.py) replaces
the two controller-side reserve calls with one HIA operation per pair.
It checks the reserved list against the leases actually used to run
tasks and the [HIA choice](x86-smp-pool-claim-choice.md) consumed on
each subsequent return. The observer tries a dirty tail, zero count,
misaligned list, misaligned witness and repeat with nonempty output.
No caller executes a task before both requested slots are reserved.

Three PC and three Q35 MTTCG cold boots verified 72 full batches,
144 reservations, 360 batch refusals, 288 IRQ return choices, 864
switches and 144 releases. Both raw and packed replays passed. The
verifier rejected 68,424 modified observations and logs. The native
reservation bound includes the cancellation path. The total with its
observer frames is 8,888 bytes, leaving 56,520 bytes above the guard.
The timer and return-claim paths retain 47,096 and 54,136 bytes,
respectively. The deepest sampled task suspension retains 15,288 bytes.

This profile uses two fixed worker CPUs with two slots each. The host
suite covers wider batches and partial fills. General boot-time task
construction remains outside the test.

~~~sh
python3 -IB tests/test_x86_pool_reserve_roster.py --compiler "$K"
function verify_roster_batch() {
    python3 -IB tests/test_x86_smp_pool_reserve_roster.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" "$@"
}
verify_roster_batch --output build/roster-batch
verify_roster_batch --output build/roster-batch --replay --pack build/roster-batch-archive
verify_roster_batch --output validation/x86-smp-pool-reserve-roster-20261226 --replay
~~~
