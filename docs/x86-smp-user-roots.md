# Construct AP user address spaces in HIA

The [HIA root builder](../src/x86_smp_user_roots_v1.hepta) replaces
the page-table assembly and first user CR3 load in the [combined
kernel and user boot](x86-smp-user-handoff.md). Each application
processor builds its two private trees after all kernel workers have
returned and the retired stacks have been checked.

## Contract

The exported function accepts the base, exact 128 KiB length, AP
number and two root addresses. It returns the active first CR3 or
zero. AP1 and AP2 own separate regions at 0x500000 and 0x520000.
Before creating a mapping it requires the hardware APIC ID, IF clear,
NXE enabled, the original CR3 at 0x442000 and the exact local roots.
It checks every word of the inherited four supervisor pages, permitting
only hardware accessed and leaf dirty bits to vary. All 16,384 words
of the private area must be zero.

The mapping order is leaves, user directory, PDPT, then PML4. Both
trees must be built before loading the first root and reading back CR3.
The user text is a shared read-only 4 KiB page. Data and stack each
have a private writable NX page. Low RAM and the LAPIC are accessible
only through supervisor directory entries. Every other slot is empty.

Each AP has exclusive ownership of its region until it joins the user
rendezvous. Individual stores use zero-to-entry compare-and-exchange.
This design assumes no other CPU writes the private tables during
construction. An unexpected store conflict prevents activation but
does not roll back already written entries. Dynamic page allocation,
mapping teardown and general VM isolation remain outside this test.

## Evidence

The [fixture](../tests/test_x86_smp_user_roots.py) probes a short
extent, the other AP with its matching addresses, an aliased second
root, a nonzero last entry of the first PML4 and a nonzero last word
of the region. The two occupied slots must survive their respective
refusals. After a successful activation, re-entry must fail without
changing CR3. The fixture records the six refusals, HIA return value
and independently read live CR3 for each AP.

Three fresh boots each on PC and Q35 created 24 address spaces,
loaded 12 initial roots and rejected 72 invalid activations. The
same images ran 864 cooperative kernel switches and 768 user timer
switches. Native root setup needs at most 4,264 bytes, leaving
61,272 bytes on each controller stack. The IRQ stack slack remains
59,720 bytes.

Each 397,216-byte report includes the existing kernel and CPL3
captures, 128 bytes of activation results and all 20 complete paging
structure pages. The independent model verifies all entries and
the accessed and dirty state after execution. Raw and packed replay
passed. On the first report from each board, 10,299 table and result
mutations were rejected. They include user-visible supervisor
mappings, writable code, executable data and stack, physical aliases,
extra user mappings and a one-bit change to every captured word.

## Reproduction

Supply the same tools and objects as the previous combined test.

~~~sh
function verify_smp_roots() {
    python3 -IB tests/test_x86_smp_user_roots.py --compiler "$K" --qemu "$QEMU" \
        --switch-object "$TASK/switch-task.o" --clock-gate "$CLOCK/clock-entry.o" \
        --gate "$DUAL/irq-switch.o" --entry "$DUAL/user-frame.o" "$@"
}
verify_smp_roots --output build/user-roots
verify_smp_roots --output build/user-roots --replay --pack build/user-roots-pack
verify_smp_roots --output validation/x86-smp-user-roots-20261226 --replay
~~~
