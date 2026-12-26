# Generation-checked reschedule mailboxes

The [HIA table](../src/x86_reschedule_mailbox_v1.hepta) coordinates one
outstanding reschedule request per CPU and one per task slot. It keeps
the last acknowledged generation per slot across CPU reassignment.
The [four-CPU guest](x86-smp-pool-mailbox.md) consumes these requests
in the IRQ0 and directed IPI callbacks.

## ABI

The caller owns 1,024 contiguous zero-initialized bytes, aligned to
eight, mapped in the lower 47-bit address range above the first page.
Words 0 through 63 are indexed by CPU. Words 64 through 127 are indexed
by task ID minus one. No table reset is allowed while generations can
be replayed. The table never dereferences a task stack.

Each ticket packs a generation in bits 24 through 62, the CPU plus one
in bits 16 through 23 and a one-based task ID in bits 8 through 15.
CPU numbers range from 0 through 63 and task IDs from 1 through 64.
Bits 0 through 7 and bit 63 must be clear. Eligible generations start at
2 and stop at 2^39 − 2, leaving room for the resumed generation.

| Export | Arguments after base and length | Effect |
| --- | --- | --- |
| f0 | cpu, ticket | Reserve task history and post the owner's ticket on an idle CPU lane |
| f1 | actor, cpu, state | Read a matching pending request for the peer or a resolved request for the owner |
| f2 | actor, cpu, ticket, state | Advance only the observed ticket at the expected phase |

State 1 belongs to the resolver on CPU `cpu ^ 1`. State 2 belongs to
the original owner on `cpu`. All calls return the ticket on success
and zero on ordinary refusal. The all-ones result indicates a broken
invariant during rollback or final publication and requires stopping
the protocol.

Posting first compares the task's generation with its previous completed
generation, then reserves the task word as `ticket | 1` using a locked
compare-and-exchange. A failed attempt to publish on the CPU lane
restores the task's prior history. The resolver promotes the lane from
`ticket | 1` to `ticket | 2`. The owner clears the lane and advances
the task word to `ticket | 4`. The held task word prevents reuse during
the short interval between those two updates. Replaying a completed
ticket on a different CPU also fails.

The read operation supplies a snapshot. Commit repeats the checks and
uses an exact atomic transition. The table assumes cooperative callers,
authenticated CPU indices supplied by the caller, a valid mapping and
exclusive use of the protocol for all mutations. Callers must still
check live pool ownership and serialize side effects of the resolver
and selector. The mailbox alone cannot verify a future lease or undo a
wake that already changed pool state. A lost consumer leaves the request
outstanding.

## Host checks

~~~sh
python3 -IB tests/test_x86_reschedule_mailbox.py --compiler "$K"
~~~

The [host harness](../tests/test_x86_reschedule_mailbox.py) compares the
emitted native object to independent per-CPU and per-task dictionaries
after every operation, including both 64-byte guards. It rotates all
64 slots across CPUs, exercises generation exhaustion, injects malformed
words and sizes, then runs a seeded 5,000-operation mixed sequence.
The differential cases included 1,432 successes, 7,992 refusals and 60
additional malformed-input refusals. In 216 eight-thread races the
native code accepted one winner per race and refused 1,512 contenders.
The races cover same-lane, same-task and duplicate submissions as well
as competing phase commits.
