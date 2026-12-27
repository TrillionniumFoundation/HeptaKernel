# Timed CPL3 tasks cross APs and return to their own CPUs

The [peer guest](../tests/test_x86_smp_user_peer.py) extends the
[post-user kernel migration guest](x86-smp-user-migrate.md). Its two
APs now exchange running user workloads while both local timers are
active. Each B task executes on its original AP, resumes on the
other AP, then resumes back home. The [timed waiting policy](x86-smp-user-timed.md)
and both independent timer sources remain active throughout.

## Ownership

A stays home. Each AP counts owner changes separately from timer
deliveries. At its ninth and twenty-fifth owner changes, A is active
and the last B job has already been saved and descheduled. Before
the new dispatch, each AP tests the outgoing B's inactive ready word
and its saved R15 tag. The [HIA rendezvous](../src/x86_smp_user_peer_v1.inc.hepta)
requires a runnable unowned B ticket at generation 5 on departure
and generation 13 on return. Calls with an invalid ticket and with
the wrong saved tag must both fail before the actual publication.
Each direction has a distinct pair of empty words. Compare-and-swap
publishes the expected ticket exactly once. The callback waits for
the other AP's matching value with a finite iteration cap.

Between those two exchanges, the [composed HIA callback](../tools/compose_x86_smp_user_peer.py)
uses the partner's B ready slot, saved frame and CR3 root. Releasing
and claiming tickets change the actual CPU field in the correct
ready table. No new user task is constructed, and no user memory
or page table is copied. Each AP retains its own LAPIC, callback,
IRQ stack, descriptor tables and A task. During the rendezvous, both
APs are in A's address spaces. The B page tables stay unchanged and
each return to B explicitly reloads that task's CR3. User retirement
and page release occur only after both B tasks have returned home.

The weights and accounting in this profile belong to the scheduling
slots on each AP. A visitor receives the destination B slot's weight
and history. Its own registers, stack, memory, ready generation and
instruction stream continue across the move. The test does not
implement per-task nice inheritance or virtual time rebasing.

## Observations

The [independent trace verifier](../tests/x86_smp_peer_trace.py)
uses the LAPIC vector, TR, IDT and GDT to identify the serving AP.
R15 and CR3 must follow the task's identity. It checks every user
register sample, instruction offset, stack pointer, flags and ordering.
Both original B runs must finish before either foreign B sample.
Both remote legs must finish before either B returns. Each B counter
must advance in both later legs. The final AP and user data, stacks,
retired tickets, cleared pages, reused slots and subsequent weighted
kernel migrations are checked against their original full models.

| User task | Initial local samples | Remote samples | Back home | Total |
| --- | ---: | ---: | ---: | ---: |
| AP1 B | 9 | 24 | 20 | 53 |
| AP2 B | 18 | 8 | 60 | 86 |

The AP1 and AP2 A tasks receive 94 and 32 samples respectively.
PC and Q35 each completed three fresh four-CPU boots. Raw and
packed replay checked 1,590 user timer events, 768 owner and root
changes, 12 timed wakes and 24 cross-CPU transfers, with 192 samples
on the foreign APs. The guest refused 48 malformed rendezvous calls.
The first trace per board includes six additional refusal checks
that alter a foreign task's CR3, R15 or physical AP's IDT. All AP
histories and both directional receipts remain subject to exact
byte comparison.

Only the native HIA callback sections and their four table entries
changed in the loaded text. The larger callbacks fit below the AP
bootstrap, inside the same kernel text mapping. The entry, IRQ gate,
user program, root, exit, release, rejoin and kernel migration paths
are byte-identical to the preceding guest. The interrupt stack bound
is 7,368 bytes with 58,168 bytes remaining. This fixture covers one
bounded pair of transfers in a fixed four-CPU machine with static
user mappings. It has no general concurrent mapping updates, CPU
hotplug, arbitrary process migration or default boot integration.

## Reproduction

Use the pinned inputs from the [weighted guest](x86-smp-user-weighted.md).

~~~sh
export HIA_DISJOINT
function run_peer() {
    python3 -IB tests/test_x86_smp_user_peer.py \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_peer --output build/user-peer
run_peer --output build/user-peer --replay --pack build/user-peer-pack
run_peer --output validation/x86-smp-user-peer-20261226 --replay
~~~
