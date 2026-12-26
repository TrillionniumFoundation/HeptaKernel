# One boot from kernel task rosters into two CPL3 schedulers

The four CPUs first execute the [kernel roster workload](x86-smp-pool-reserve-roster.md).
The [handoff](../src/x86_smp_user_handoff_v1.inc.hepta) checks the
completed work before any processor enters the [AP user workload](x86-smp-user-lapic.md).
One multiboot image, one uninterrupted QEMU launch and one event sequence
cover both phases. The bootstrap, kernel and user observation paths
are test fixtures. Linux acceptance remains on hold.

## Admission and separation

Each CPU returns to its 64 KiB controller stack and records the worker
result. HIA checks that the hardware APIC ID matches the logical CPU,
interrupts are disabled, CR3 is still 0x442000, the call-site stack
witness matches that CPU and the future rendezvous span is exactly
36,864 bytes at 0x550000. It waits for all four worker results. For
each lane it requires phase 96 and no pending mailbox. It checks the
last AP handoff, both terminal tickets at generation 19, seven cleared
metadata words and every word of the retired 16 KiB stack. A short
extent, an advanced stack witness and a stale terminal generation
must each fail before the valid call on each CPU.

The successful path requires EFER 0x500, claims the CPU's second
admission slot once, enables NXE and reads back 0xd00. All CPUs join
a second HIA barrier. AP1 and AP2 each use a private GDT, TSS, IDT,
IRQ stack and two address spaces. The four CR3 roots are 0x501000,
0x502000, 0x521000 and 0x522000. Each root maps a shared read-only
user code page at physical address 0x190000 and private writable NX
data and stack pages. Both supervisor directories retain their kernel
addresses and permissions. The latter page-table setup is still fixture
assembly in this test.

The pinned kernel worker bytes and observer PCs are compared to the
standalone image. The only eight differences in .text are the new jump
and three adjusted branch offsets. The [test](../tests/test_x86_smp_user_handoff.py)
checks each loaded section against its ELF source and pins the entire
image. The largest handoff call chain needs 5,240 bytes, leaving 60,296
bytes on the controller stack. The user IRQ bound remains 5,816 bytes
with 59,720 bytes available.

## Observations

Each PC and Q35 run produces a 315,168-byte record. The kernel model
checks the first 269,120 bytes against the first 115 events. The CPL3
model checks the next 46,048 bytes against the remaining 130 events,
including two terminal UD2 observations. All 245 global event numbers
must remain continuous. Only the user model's local input is renumbered.
The unaltered log stays paired with the guest report. Both models'
corruption controls run on the first capture per board, together with
five changes to the combined event sequence.

Three boots per machine exercised 864 kernel switches, 144 complete
reservation and reclamation cycles, 402 kernel timers, 288 directed
IPIs and 24 accepted transitions. The guest rejected 72 invalid
transitions. AP1 and AP2 handled 768 user LAPIC interrupts with 768
CR3 changes and 12 terminal traps. Both raw and compressed replay
rejected 68,424 modified kernel observations, 11,512 modified user
words and 50 modified user or boundary traces.

This is an ordered transition on four fixed CPUs. Kernel and user
tasks do not compete for one run queue. There is no return to kernel
work after the user test, teardown of live user mappings, arbitrary
executable loading or disk boot in this image.

## Reproduction

Use the compiler, QEMU wrapper and cooperative switch, kernel IRQ
gate and selected-frame user gate objects from the two linked tests.

~~~sh
function verify_smp_handoff() {
    python3 -IB tests/test_x86_smp_user_handoff.py --compiler "$K" --qemu "$QEMU" \
        --switch-object "$TASK/switch-task.o" --clock-gate "$CLOCK/clock-entry.o" \
        --gate "$DUAL/irq-switch.o" --entry "$DUAL/user-frame.o" "$@"
}
verify_smp_handoff --output build/user-handoff
verify_smp_handoff --output build/user-handoff --replay --pack build/user-handoff-pack
verify_smp_handoff --output validation/x86-smp-user-handoff-20261226 --replay
~~~
