# Reciprocal AP timer wakes before CPL3 task exchange

The [remote wake guest](../tests/test_x86_smp_user_remote_wake.py)
keeps the ready-table sleeps, failed early claims and real user
returns of the [blocked profile](x86-smp-user-blocked.md). At local
timer delivery 7, AP1 performs the actual wake of AP2's A job. AP2
performs the corresponding operation on AP1's A job. Both APs have
been running their own B tasks during the sleep interval.

## Rendezvous and wake

The [callback composition](../tools/compose_x86_smp_user_remote_wake.py)
replaces the successful local wake with a reciprocal exchange.
Each AP first attempts the wrong target queue and the wrong peer
receipt address. The [HIA operation](../src/x86_smp_user_remote_wake_v1.inc.hepta)
requires the exact source and target addresses, slot 1 and a
512-byte ready table. A rejected route leaves both receipts empty
on the calling side.

Each AP next checks its local ownerless sleeping ticket and publishes
the local queue address in a previously unused history word. After
the partner announces its own queue, HIA verifies that the partner's
A ticket is also ownerless and asleep. It calls the existing ready
wake handler on that remote table with mask 1, reads back the exact
runnable ticket and publishes the target address in a second word.
A bounded wait requires a matching acknowledgement from the peer
before the original callback resumes. Each AP's duplicate local
wake must now return zero.

| Sending AP | Arrival at offset 1,728 | Completion at offset 1,736 |
| --- | --- | --- |
| AP1 | 0x500000 | 0x520000 |
| AP2 | 0x520000 | 0x500000 |

The receiver observes its own runnable 0x2000100 ticket. It still
performs the weighted choice and the ready claim on its own CPU.
The AP1 A task next runs at sample 8 and the AP2 A task at sample
11. The combined hardware trace has to place both seventh deliveries
before the first resumed A sample on either AP. The second half of
the workload still transfers the B tasks in both directions,
checks their accumulated service and completes the original user
release and kernel migrations.

## Results

PC and Q35 each ran three fresh four-CPU boots. Raw and compressed
replay checked 12 remote ready wakes, 24 bad-route refusals and 12
unsuccessful duplicate local wakes. The six boots retained 1,476
user timer samples, 24 B task transfers and 96 foreign samples.
The AP interrupt stack bound is 11,736 bytes, leaving 53,800 bytes.
Each observation contains 640,496 bytes and the original interrupt
log remains separate.

The two APs must both be active. The rendezvous has a finite poll
limit and a missing participant stops the fixture. The experiment
does not issue a new IPI, wake an idle CPU, implement a general
timer queue or recover a transaction after a partner failure.
It retains the earlier static user mappings and fixed AP roles.

## Reproduction

Use the [blocked profile's](x86-smp-user-blocked.md) pinned inputs.

~~~sh
export HIA_DISJOINT
function run_remote_wake() {
    python3 -IB tests/test_x86_smp_user_remote_wake.py \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_remote_wake --output build/user-remote-wake
run_remote_wake --output build/user-remote-wake --replay --pack build/user-remote-wake-pack
run_remote_wake --output validation/x86-smp-user-remote-wake-20261226 --replay
~~~
