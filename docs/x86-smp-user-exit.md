# Retire the AP user pair and return to the kernel root

The [paired termination callback](../src/x86_smp_user_exit_v1.inc.hepta)
is linked with the same HIA ready set used by the CPL3 schedulers.
The [guest](../tests/test_x86_smp_user_exit.py) extends the preceding
[page table run](x86-smp-user-roots.md). Each of two APs services 64
LAPIC interrupts and runs two non-yielding user tasks. Task A's final
UD2 is the agreed end of the pair. Task B is cancelled at that point.
The guest has no general exception or process-exit ABI.

## Admission and return

Before committing either retirement, HIA checks the AP region, exact
terminal frame address, APIC ID, live CR3, both GS bases, IF state,
masked and stopped timer and empty timer ISR. The observed frame must
contain the local task tag, user selectors, UD2 address, stack top and
required RFLAGS bits. It also checks the exit marker, interrupt count,
running ticket, peer state, final dispatch log and callback context.
All these checks run on the interrupt stack. The maximum native call
chain including the 160-byte frame is 5,544 bytes, leaving 59,992
bytes. The earlier timer callback needs 5,816 bytes.

A retires at generation 34. The owner takes B at generation 34 solely
to retire it, then checks that no runnable task remains. The callback
clears the dormant kernel GS pointer, reloads the kernel root 0x442000
and verifies both by readback. The returned controller stack address
is derived from the hardware-checked CPU. The fixture compares it
against the pre-entry stack pointer before loading RSP. AP1 returns
to 0x466000 and AP2 to 0x476000. Both remain with interrupts disabled.

The AP regions are single-writer and the callback assumes exclusive
local ownership. A commit failure halts the test without attempting
to roll back an earlier retirement. Supervisor descriptors and stack
storage are retained. The terminal path never frees the active IRQ
stack. The original kernel workers are not restarted in this test.

## Captures and checks

The 397,472-byte observation includes the retained trap frames, full
paging structures and 128 new bytes per AP. The verifier checks the
ready set and both GS bases after retirement, the initial and restored
stack pointers, the kernel CR3 and five refused calls per AP. It then
supplies the separately recorded pre-exit tickets to the previous
scheduler model and checks all unchanged fields. A short region, peer
CPU, shifted frame, stale generation and repeated retirement must fail.

Three fresh boots on each of PC and Q35 observed 24 user retirements,
12 returns to kernel roots and controller stacks, 60 invalid exits,
864 kernel switches and 768 user timer switches. Both raw and compressed
replay passed. Corruptions of all extra observer words and the four
terminal tickets were rejected on the first run of each board in
addition to the inherited kernel, user and paging controls.

## Reproduction

Use the objects from the preceding test.

~~~sh
function verify_smp_exit() {
    python3 -IB tests/test_x86_smp_user_exit.py --compiler "$K" --qemu "$QEMU" \
        --switch-object "$TASK/switch-task.o" --clock-gate "$CLOCK/clock-entry.o" \
        --gate "$DUAL/irq-switch.o" --entry "$DUAL/user-frame.o" "$@"
}
verify_smp_exit --output build/user-exit
verify_smp_exit --output build/user-exit --replay --pack build/user-exit-pack
verify_smp_exit --output validation/x86-smp-user-exit-20261226 --replay
~~~
