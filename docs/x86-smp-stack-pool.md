# Four CPUs compete for two HIA stack slots

This [campaign](../tests/test_x86_smp_stack_pool.py) exercises the
[stack pool](x86-stack-pool-v1.md) with real guest stack switches. The
four controllers share one pool across 24 rounds. Each CPU starts its
scan at slot 1. The HIA reservation operation determines which CPUs
own available slots. There is no preferred winner or fairness claim.

## Guest execution

The fixture reuses the four-CPU bootstrap, HIA admission and bounded
rendezvous from the [cooperative test](../tests/test_x86_smp_cooperative.py).
The new [C observer](../tests/fixtures/x86_smp_stack_pool/observe.c)
drives the workload, prepares entry frames, supplies sentinels and
records observations. The pool state machine, ready claims, stack
selection, updates, context switch and release are native HIA objects.

Four barriers in each round separate initialization, reservation,
execution and peer release. Every CPU sees the same slot availability
at the start of a race. No CPU can return its reservation until all
four scans finish. Concurrent winners have separate ready sets, task
tables and stack storage. A task enters on a pristine 16 KiB stack,
yields through nested calls, resumes on the selected inactive frame
and finally yields to retire. Only its controller can acknowledge the
terminal ready ticket. Its paired controller checks for that receipt,
acknowledges and reclaims after the third barrier. Reuse cannot begin
until all pairs complete the fourth barrier.

| Image | Expected transitions per boot |
| --- | --- |
| race | 48 reservations, 48 complete lifetimes, 48 denials |
| cancellation | 12 clean cancellations before activation, 36 complete lifetimes |
| exhausted | Slot 1 lacks room for two claims, slot 2 runs 24 lifetimes |
| retained | CPU 0 initially reserves slot 1. CPU 1 withholds acknowledgement after retirement. Slot 2 runs 24 lifetimes |

The retained control records a full copy of the suspended stack before
the first refused release. After 23 further races, the complete final
pool must contain that same stack, owner receipt, ready tombstone,
active metadata and guards. Its saved frame, locals and original body
fingerprint are checked. Reclaimable slots instead contain zeroed stack
bodies and rows, the final released generation, historical CPU peaks
and intact guards.

## Evidence

A fresh run produced 12 PC and Q35 MTTCG boots, 482 reservations, 670
denials, 24 cancellations, 458 retirements and 456 releases. Two
deliberately retained stacks remained intact. This run recorded 219
changes of reserving CPU between successive reservations of the same
slot. That count varies with timing. There were 414 denied requests
using an earlier lifetime's exact lease and terminal ticket. Additional
checks exercised missing peer acknowledgements, stale generations,
foreign selectors, attempted retirement while running and duplicate
release.

The 1,832 actual context switches used the same 31-byte SysV switch
object as the cooperative tests. Its six callee-saved registers and
return PC are checked on both suspended frames. The task's prior
sentinels are checked on resumption and the controller's on each
return. The observed inactive frame depths were 424, 616, 808 and
1,000 bytes. At the deepest observed suspension, 15,256 bytes remained
above the low 128-byte canary region. These measurements describe
suspended frames only.

Each raw capture contains 203,584 bytes. The Python model decodes
winner locations and requires one unique owner per available slot.
It reconstructs all tickets, the full 96-phase admission record, stack
addresses, locals, guard patterns, register observations, history,
CPU peaks, peer actions and final pool. It checks the retained body
against a pinned fingerprint. The verifier rejected 101,820 modified
captures, including one bit flip per word for the first PC capture of
each image and separate malformed winner inputs.

## Reproduction

Use the same compiler, switch object and QEMU wrapper as the cooperative
tests. The image hashes use GCC 13.3 and GNU binutils 2.42.

~~~sh
function check_stack_pool_guest() {
    python3 -IB tests/test_x86_smp_stack_pool.py --compiler "$K" \
        --switch-object "$SWITCH" --qemu "$QEMU" "$@"
}
check_stack_pool_guest --output build/pool-fresh
check_stack_pool_guest --output build/pool-fresh --replay --pack build/pool-pack
check_stack_pool_guest --output validation/x86-smp-stack-pool-20261226 --replay
~~~

Replay rebuilds the images, verifies every capture and checks the
canonical summary without starting QEMU. This is a cooperative test
with interrupts disabled, fixed CPU identities, trusted controller
witnesses and no asynchronous stack references. It leaves the default
runtime, IRQ scheduling and Linux acceptance unchanged.
