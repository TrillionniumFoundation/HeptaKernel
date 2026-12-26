# One HIA call to park and publish a task

The [owner submission](../src/x86_pool_submit_v1.inc.hepta) registers
a completion deadline and publishes a reschedule request. Ownership
of the CPU lane and task history is established before the operation
can suspend the task. An occupied mailbox therefore cannot strand a
newly parked task.

## Interface and publication order

The [composer](../tools/compose_x86_pool_submit.py) preserves the four
paired-clock exports and replaces the second export with
`owner_submit(pool, bytes, cpu, lease, ticket, record)`. In this profile
the request ticket equals the initial lease. The controller record
holds the expected selected SP, suspended SP, wait kind 1 and a delay
from 1 through 65,535. The pool header now contains the 1,024-byte
[mailbox](x86-reschedule-mailbox-v1.md) at offset 3,072, immediately
after the completion table. Both interrupt handlers use this location.

1. Validate the lease, active slot, controller witness and mailbox
   addresses. Reserve the CPU lane with `ticket | 8`. This private
   staging state cannot be read or committed as a live request.
2. Read the task history. The [slot check](../src/x86_pool_submit_slot_v1.inc.hepta)
   accepts a pristine entry or a strictly older acknowledgement for the
   same task. Reserve the task history with the same staging code.
3. Invoke the existing deadline and suspension operation internally.
   On ordinary refusal restore the exact task history, then clear the
   CPU lane. No timer or pending request remains.
4. Once parked, publish `ticket | 1` to the history first, then to
   the lane. The final compare-and-exchange exposes the request to
   its resolver. The caller receives the next ticket.

A zero return means ordinary refusal. All ones signals an internal
conflict and requires stopping. The code assumes a validated mapped pool,
cooperative consumers and exclusive protocol use. It cannot recover
from a controller dying between updates or foreign writes to staging
words. The lane reservation may cause transient contention refusals.
This operation handles one wait per lease.

## Checks

The [host test](../tests/test_x86_pool_submit.py) snapshots the whole
allocation, executes the original separate registration and mailbox
calls, restores the snapshot, then compares every byte with the combined
call. It covered all 64 CPU and task indices and 96 successful comparisons.
Thirty-two cases raced eight contenders on one request. Every race had
one winner. Another 704 refusals preserved the allocation, including
malformed stack records, invalid delays, consumed slots, partial records,
occupied lanes, staging reads, premature commits and duplicates.

The [guest](../tests/test_x86_smp_pool_submit.py) uses the same paired
clocks and repeated LAPIC shots as the
[deadline guest](x86-smp-pool-lapic-wait.md). It links no standalone
mailbox publisher, reader, commit or deadline-arm export. The
[observer](../tests/fixtures/x86_pool_submit/submit.inc.c) tries a zero
delay before every submission and a duplicate immediately afterward.
The peer must see a published ticket and later the owner must see the
acknowledgement.

Six fresh PC and Q35 MTTCG boots recorded 288 successful submissions,
288 invalid-delay refusals, 288 duplicate refusals, 504 timer interrupts,
216 rearms, 288 IPIs and 1,152 switches. Raw and packed replay passed
with 50,958 modified capture or log refusals.

The maximum native submission chain is 13,400 bytes. Including the
observer frames, the larger of the two submitters needs 13,880 bytes,
leaving 51,528 above the 128-byte guard. Interrupts remain disabled during
submission. The separate largest interrupt path needs 14,040 bytes,
leaving 51,368. The sampled task maximum remains 1,000 bytes below its
16 KiB stack top.

## Reproduction

~~~sh
python3 -IB tests/test_x86_pool_submit.py --compiler "$K"
function check_pool_submit() {
    python3 -IB tests/test_x86_smp_pool_submit.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_submit --output build/pool-submit-fresh
check_pool_submit --output build/pool-submit-fresh --replay --pack build/pool-submit-pack
check_pool_submit --output validation/x86-smp-pool-submit-20261226 --replay
~~~
