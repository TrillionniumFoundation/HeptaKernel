# Return two APs to the kernel task pool after user work

The [rejoin controller](../src/x86_smp_user_rejoin_v1.inc.hepta)
extends the existing HIA pool allocator. The same two APs that ran
the CPL3 tasks now take new kernel work in the same boot. The
[release test](x86-smp-user-release.md) runs in full first.

## Ownership

The BSP finishes recording cleared user pages before releasing the
next jobs. HIA requires both scrub receipts, that BSP grant, the
expected hardware CPU, IF clear, the kernel CR3, the exact controller
stack witness and the linked entry point. For AP1 it requires slot
2, for AP2 slot 3. Both the slot and ready ticket must still be
retired at generation 19.

The allocator reserves generation 20 without resetting the pool.
HIA installs the fixed kernel entry at the pristine frame and checks
activation. The original HIA dispatcher selects that stack. The
[observer](../tests/test_x86_smp_user_rejoin.py) calls the same
native switch as the earlier kernel phase. Each new job runs on its
own 16 KiB stack, verifies its live ticket, CPU and stack, then sums
the 512 retained user scheduler words with its ticket as the seed.

The controllers resume, check the saved frames and retire their jobs.
The BSP acknowledges AP1. AP3 acknowledges AP2. Each peer verifies
that early release fails, then acknowledges and recycles its peer's
slot once. All 65,536 bytes of the two slots must match the earlier
verified kernel capture after four generation changes and the exact
per-CPU peak updates. The [stack selector](../src/x86_task_stack_selector_v1.hepta)
samples the incoming frame at dispatch. Its depth is 64 bytes.
A CPU that never ran this slot in the earlier roster advances its
zero peak to 64. Larger peaks remain unchanged. The outgoing 72-byte
frame is never dispatched again. The [paired peak test](../tests/test_x86_smp_user_rejoin_peak.py)
checks all combinations of six previous values for each AP.
The code retains the earlier timer and user evidence. No interrupts
are enabled during the returning jobs.

## Results and limits

Three boots per board on PC and Q35 observed 12 post-user kernel jobs,
24 additional native stack switches and 12 peer reclamations. These
are in addition to the earlier 864 kernel switches and 768 user
preemptions. The guest refused 144 negative operations, including
stale generations, invalid entry points and attempts at duplicate
or unacknowledged release. Raw and packed replay checked the 570,864
bytes per boot and rejected 16,576 altered post-user words on the
first capture per board.

The new reservation call chain is bounded by 9,224 bytes with
56,312 bytes free on the controller. The new worker needs at most
2,600 bytes and leaves 13,784 bytes of its task stack. This is a
fixed pair of post-user jobs on two APs with permanent peers. The
observer still provides the bootstrap and native call sites.

## Reproduction

~~~sh
python3 -IB tests/test_x86_smp_user_rejoin_peak.py
function verify_smp_rejoin() {
    python3 -IB tests/test_x86_smp_user_rejoin.py --compiler "$K" --qemu "$QEMU" \
        --switch-object "$TASK/switch-task.o" --clock-gate "$CLOCK/clock-entry.o" \
        --gate "$DUAL/irq-switch.o" --entry "$DUAL/user-frame.o" "$@"
}
verify_smp_rejoin --output build/user-rejoin
verify_smp_rejoin --output build/user-rejoin --replay --pack build/user-rejoin-pack
verify_smp_rejoin --output validation/x86-smp-user-rejoin-20261226 --replay
~~~
