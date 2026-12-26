# Concurrent CPL3 preemption on two application processors

Four vCPUs use the existing HIA SMP admission and rendezvous. AP1 and
AP2 each run two non-yielding CPL3 loops. Their schedules overlap.
The BSP collects the final images and AP3 participates in the startup
barrier. PC and Q35 use multithreaded TCG without instruction counting.

## Isolation and ownership

The [composer](../tools/compose_x86_smp_user_lapic.py) specializes
the [two-root CPL3 scheduler](x86-irq-preempt-user.md) for each AP.
An AP must match the hardware APIC ID, the compiled callback address,
the active root, its two page-table roots, arena and exact interrupt
frame before publishing either ready ticket. Different task tags and
ticket owner bits distinguish the processors. The callback addresses
are pinned against the linked symbols in every image.

| Resource | AP1 | AP2 |
| --- | --- | --- |
| Scheduler and GS context | 0x500000 | 0x520000 |
| Root A | 0x501000 | 0x521000 |
| Root B | 0x502000 | 0x522000 |
| TSS RSP0 | 0x514000 | 0x534000 |
| IDT | 0x51f000 | 0x53f000 |
| LAPIC vector | 0x31 | 0x32 |
| User tags | 0x101, 0x102 | 0x201, 0x202 |

Each AP has its own writable GDT and TSS, interrupt descriptor table,
64 KiB IRQ stack with boundary guards, scheduler arena and GS dispatch
record. Each task has a separate PML4, PDPT, user directory, user page
table, NX writable data page and NX writable stack. The user instruction
page is shared read-only. All four tasks see instructions at 0x40000000,
data at 0x40001000 and the stack ending at 0x40003000. The shared
supervisor and LAPIC directory entries have the user bit clear.
PCID is disabled. The trees are fixed for the full run.

The [assembly fixture](../tests/fixtures/x86_smp_user_lapic/entry.inc.S)
extends the four-CPU bootstrap and constructs the mappings, GDT, TSS
and IDT. It runs the original user stimulus and collects the terminal
UD2 frames. The compiled HIA user-entry and selected-frame IRQ gates
perform the user returns. The [HIA timer helpers](../src/x86_smp_user_lapic_v1.inc.hepta)
arm the local one-shot timer, check its in-service bit, vector, divisor,
initial count and expiration, mask it, acknowledge it and rearm only
for another switch. The first interval is 500,000 counts and subsequent
ones are 250,000 counts at divide-by-16.

The scheduler checks IF, the outgoing CR3 and exact frame, releases
the ready owner, claims the other task, records its ticket and saves
the interrupted frame. It installs and rereads the selected CR3. On
the 64th switch the timer is stopped and the active task A receives
the terminal flag in its own data page. The gate restores that task's
registers and returns to CPL3 before the terminal trap.

## Captures and refusals

The [verifier](../tests/test_x86_smp_user_lapic.py) checks every IRQ
and terminal event against the expected processor, address space,
GS, descriptors, selector values, stack address, user instruction
boundary and task registers. It reconstructs both last interrupted
frames per AP and the terminal frames, data and stack tails, page-table
entries including accessed and dirty bits, and every ready ticket.
The first interrupt on each AP must precede the other AP's exit. The
checker allows identical repeated interrupted frames during a host
scheduling delay. It requires at least 16 increasing samples among
31 consecutive comparisons for each task.

Three PC and three Q35 cold boots completed 768 interrupts and CR3
switches and 12 terminal traps. All four tasks advanced on every
sample comparison in all six boots. The IRQ traces changed processor
113 to 127 times per boot. Eight more boots supplied a short arena,
an aliased second root, the other AP's interrupt stack or the other
AP's callback. Both APs had to return the refusal code with a zeroed
scheduler arena and no user events. All images keep the same callback
addresses. Raw and compressed replay passed and the checks rejected
56,632 changed words and 48 modified traces.

The native setup bound is 5,256 bytes. The callback bound is 5,656
bytes, or 5,816 bytes with the gate frame. The remaining IRQ stack
space is 59,720 bytes. This is fixed SMP preemption of trusted loops.
It does not exercise user fault recovery, task migration across CR3
owners, FPU context, mapping teardown or a disk-booted workload.

## Concurrent terminal trace regression

A separate PC run printed the second AP's complete UD2 diagnostic
marker between the first AP's terminal SP and register dump. The
two numbered CPU records and the guest capture remained intact.
The [regression](../tests/test_x86_smp_user_lapic_trace.py) replays
the original immutable [input](../tests/fixtures/x86_smp_user_lapic/overlap.bin.xz)
and checks eight legal boundaries and 16 refusals.

The verifier can associate a complete terminal marker with its
next numbered UD2 dump if the marker interleaved with at most one
record from the other AP at a line boundary, directly after the complete SP field,
or after the complete header EAX field just before its newline. The last
position also occurred in the combined kernel and CPL3 guest. A late marker, an overlap with the same CPU, a split field,
a changed marker or a crossed intervening record is refused. Register
dumps keep their original byte order. All scheduler, count, trace,
descriptor and raw state checks still apply. The archived primary
captures are unchanged. A separate 24-boot run with eight positive
repeats per board and both forms of replay verified 2,048 further
interrupts.

## Reproduction

Use the kernel compiler and QEMU wrapper, with the selected-frame gate
and entry objects built for the single-CPU CPL3 test.

~~~sh
python3 -IB tests/test_x86_smp_user_lapic_trace.py
function verify_smp_user_lapic() {
    python3 -IB tests/test_x86_smp_user_lapic.py --compiler "$K" --qemu "$QEMU" \
        --gate "$DUAL/irq-switch.o" --entry "$DUAL/user-frame.o" "$@"
}
verify_smp_user_lapic --output build/smp-user
verify_smp_user_lapic --output build/smp-user --replay --pack build/smp-user-archive
verify_smp_user_lapic --output validation/x86-smp-user-lapic-20261226 --replay
verify_smp_user_lapic --output validation/x86-smp-user-lapic-extra-20261226 --replay --repeats 8
~~~
