# Earliest future wait and bounded timer rearm

This profile extends the [four-slot dual queue](x86-smp-pool-dual-queue.md).
The timer may now fire before any task on its worker becomes eligible.
The [callback](../src/x86_pool_queue_rearm_v1.inc.hepta) first calls the
cyclic resolver. A zero result triggers a separate check of future work.
Only a valid future wait permits another shot. No IPI is issued on an
early shot.

The [HIA helper](../src/x86_pool_next_deadline_v1.inc.hepta) inspects
the owner lane and cursor, then makes one bounded pass over the shared
history. For each pending request of that worker it checks the task ID,
lease, completion epoch, waiter, deadline registration, blocked ready
word and credit count. The remaining time must lie in 1 through 65,535
ticks under unsigned wraparound subtraction. An eligible or inconsistent
pending request causes refusal. The smallest remaining distance wins,
with ascending slot ID as the tie breaker for this diagnostic record.
The eventual dispatch still uses the cyclic cursor.

The helper is a snapshot for the idle controller protocol. Its timer CPU
owns the clock, its paired worker waits for the IPI and neither releases
nor submits a task during the scan. The other pair has a separate lane
and clock. General concurrent producers and task migration during the
snapshot would require further synchronization.

The [composer](../tools/compose_x86_pool_queue_rearm.py) adapts the
pending-frame check to the four-slot layout. On a verified early shot
it records the earliest ticket OR 8 together with the interrupted SP,
PC and flags. This tag belongs to the IRQ trace. The mailbox remains
empty until actual selection. The guest allows at most three timer
shots for one dispatch, and 64 total shots per clock. This case
exercises 39 real shots on each of CPU 0 and AP3 per boot.

## Native and guest checks

The [native test](../tests/test_x86_pool_next_deadline.py) extracts
the same future-wait helper and its dependencies. Five episodes checked
73 earliest selections and 74 releases, including 64 simultaneous waits,
equal deadlines, 64-bit clock wrap and a 65,535-tick delay. All 534
rejected operations preserved the allocation.

The [guest verifier](../tests/test_x86_smp_pool_queue_rearm.py) uses
the deadline pairs (3, 2), (3, 3), (2, 3) and (3, 3). The second
pattern has one preposted completion. The two workers follow different
phases of the pattern. Three fresh PC and three fresh Q35 MTTCG boots
produced 468 timer interrupts, 180 early rearms, 72 early ties,
288 directed IPIs, 36 completion wins, 252 timeout wins, 1,152 switches
and 288 confirmed releases. Raw and packed replay and 67,370 altered
capture or log refusals passed.

### Immediate timer re-delivery

One PC capture from the initial series failed the live flags check.
The second BSP timer interrupted the same instruction with RF set in
the live flags. The first interrupt's saved frame contained the same
flags, including RF. The two CPU dumps had equal general registers,
instruction and stack pointers, descriptors and control registers.
The [preserved regression](../tests/fixtures/x86_pool_early_queue/rearm-rf.bin.xz)
contains the original 269,120-byte observation followed by its complete
interrupt log. The test verifies this capture separately on every run.
It contributes zero fresh boots.

Live RF is allowed only for a subsequent shot of the same timer CPU in
the same dispatch round. The flags must equal the previous guest-saved
flags and both architectural dumps must match. The comparison excludes
the global delivery sequence, the separately checked RF value and QEMU's
internal lazy condition-code operands. The verifier rejects RF on a
first delivery, on a worker IPI, or with a changed register or prior
saved flag. Six focused mutations of the preserved case target first delivery,
changed registers and the saved flags. The new six-boot series contained four immediate re-deliveries.

| Path | Bound in bytes | Bytes left above guard |
| --- | ---: | ---: |
| Worker submission | 13,928 | 51,480 |
| CPU 0 and AP3 IRQ | 17,192 | 48,216 |
| AP1 and AP2 IRQ | 17,176 | 48,232 |
| Deepest sampled task suspension | 1,000 | 15,256 |

This profile covers one-shot local timers and idle-worker interrupts.
It leaves asynchronous running-task preemption and a general Linux timer
queue open.

~~~sh
python3 -IB tests/test_x86_pool_next_deadline.py --compiler "$K"
function check_pool_queue_rearm() {
    python3 -IB tests/test_x86_smp_pool_queue_rearm.py --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" \
        --qemu "$QEMU" "$@"
}
check_pool_queue_rearm --output build/pool-rearm-fresh
check_pool_queue_rearm --output build/pool-rearm-fresh --replay --pack build/pool-rearm-pack
check_pool_queue_rearm --output validation/x86-smp-pool-queue-rearm-20261226 --replay
~~~
