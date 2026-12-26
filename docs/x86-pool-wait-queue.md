# Bounded per-owner HIA wait queues

One controller can park several live tasks while keeping one selected
stack per delivery. The [composer](../tools/compose_x86_pool_wait_queue.py)
combines the [resubmission](x86-smp-pool-resubmit.md) code with an
[enqueue commit](../src/x86_pool_enqueue_v1.inc.hepta) and a
[bounded scanner](../src/x86_pool_wait_queue_v1.inc.hepta). This profile
has a different mailbox protocol. Build its operations and interrupt
program together. The single-wait profiles remain separate.

## State and operations

Word indices are relative to the aligned pool base. Task IDs start at 1
and CPU indices at 0. The existing pool limits both counts to 64.

| Word | Contents |
| --- | --- |
| 2 + cpu / 2, rounded down | Clock of the controller pair |
| 64 + owner | Last winning task, zero before first dispatch |
| 128 + 4 × (task − 1) | Start of the four-word completion cell |
| 384 + owner | Exclusive lane for submission, scanning or a resolved task |
| 447 + task | Generation-tagged per-task wait history |

The owner submits a lease, current ticket and controller-local record.
It stages the lane and task history, validates the old SP, saves the
new SP, arms the deadline and publishes the pending history (ticket
OR 1). The final commit clears the lane. Another slot can now park.
An ordinary registration refusal restores the previous history and lane.

A resolver calls the scanner with the pool base, byte count, resolver CPU
and its stack witness. The owner is the resolver's paired CPU (XOR 1).
An atomic compare-exchange reserves the owner's empty lane with 16.
The resolver inspects at most one full rotation starting after the last
winner. It checks the pending tag, owner, task ID and active lease before
calling the existing completion-versus-timeout operation. The cell and
registered deadline must name the same ticket. The first eligible task
advances the cursor. The resolver publishes the ticket OR 2 on the lane
and returns the ticket OR 1 for a completion or OR 2 for a timeout.
A zero result means refusal, contention or no eligible task. An empty
rotation leaves the cursor unchanged.

The receiving CPU claims the exact next generation, validates the saved
stack and acknowledges the resolved lane and history. A second resolver
cannot select another task while the resolved lane remains occupied.
The all-ones return marks an invariant failure after commitment. The
caller must stop on that result. A single owner runs each worker and only
one authorized peer handles its wake IRQ. Slot release still needs the
terminal owner acknowledgement and matching peer confirmation.

## Native evidence

The [host test](../tests/test_x86_pool_wait_queue.py) extracts the same
scanner and its direct dependencies from the interrupt program. Its
native operations run over synthetic controller and task stacks. Each
successful queue operation is compared over the entire allocation with
the separate park, publish or resolve operation plus the modeled queue
words. Tests cover 1, 2 and 64 slots, CPU indices through 63, clock wrap,
slot reuse, stale history, malformed witnesses and busy lanes.

The nine episodes yielded 202 submissions and releases. Completions
won 66 times and deadlines won 136 times. Twenty-four eight-thread races
had exactly one winning scan each. The 1,150 explicit rejected calls
all preserved the full allocation. The races use concurrent host calls
on the same parked state, with no concurrent release or owner mutation.
The [guest evidence](x86-smp-pool-queue.md) verifies actual stack returns.

~~~sh
python3 -IB tests/test_x86_pool_wait_queue.py --compiler "$K"
python3 -IB tools/compose_x86_pool_wait_queue.py --target operations > build/queue-submit.hepta
python3 -IB tools/compose_x86_pool_wait_queue.py --target scan > build/queue-scan.hepta
python3 -IB tools/compose_x86_pool_wait_queue.py --target irq > build/queue-irq.hepta
~~~
