# PIT preemption between two CPL3 address spaces

The test starts two non-yielding user loops on one emulated x86-64 CPU.
Each sees the same read-only instruction page at 0x40000000, a private
writable data page at 0x40001000 and a private writable stack ending at
0x40003000. The two page-table trees share supervisor mappings. They
have different PML4, PDPT, user PD, user PT, data and stack pages.
PCID is off. There is no shared writable user mapping.

## What runs in HIA

The fixture supplies multiboot entry, static mappings, GDT, TSS, IDT,
the short user stimulus and the final exception observer in assembly.
IRQ0 goes straight to the compiled selected-frame gate. The HIA startup
routine checks the arena, roots, active CR3, callback range, ring-0 frame
address and IF before publishing two tasks. It prepares the 160-byte
IRET frames, sets up GS, programs PIC and PIT channel 0 and returns the
first context for the compiled user entry terminal.

Each callback verifies the IRQ stack location, current root, IF and
in-service bit, then commits the outgoing ready ticket and claims its
peer. It records the new ticket, copies the interrupted registers to
the outgoing slot, installs and rereads CR3, acknowledges the PIC and
returns the selected slot to the HIA gate. The gate checks the frame
before restoring registers, swapping GS and executing IRETQ.

Every 64th switch ends a run. The callback masks IRQ0 and sets a flag
at the shared virtual address in A's active mapping. A stops at UD2.
The observer emits physical data and stack tails, stack guards, the
scheduler arena, the terminal frame and CR3. The checker uses the
interrupted instruction to decide which of B's stores should be visible.

## Reproduce

Use the pinned kernel compiler and QEMU wrapper. After running
`tools/rebuild_hia_irqclock.py`, use the resulting bridge and the same
Hepta input tree for both user terminals.

```sh
python3 -ISB tools/rebuild_hia_user_preempt.py \
  --root "$HEPTA" --bridge "$CLOCK/bridge-compiler" --output "$DUAL"
python3 -ISB tools/rebuild_hia_user_preempt.py \
  --root "$HEPTA" --bridge "$CLOCK/bridge-compiler" --output "$DUAL" --verify
python3 -ISB tests/test_x86_irq_preempt_user.py \
  --compiler "$KERNEL" --qemu "$QEMU" --gate "$DUAL/irq-switch.o" \
  --entry "$DUAL/user-frame.o" --output validation/x86-irq-preempt-user-20261226 --replay
```

For fresh boots, remove `--replay` and use an absent output directory.
The 24 positive runs span PC and Q35, icount shifts 1, 2 and 3, and
four repetitions. The other four runs verify that duplicate roots and
a short arena are refused without modifying the arena. The checker
compares the 1,536 interrupt records to alternating address spaces and
task tags, checks progress and instruction boundaries, reconstructs
each last interrupted frame and the terminal frame, and compares every
captured word. Pinned TCG adds RF on exception delivery. Controls alter
5,330 individual words and 144 interrupt logs.

This is a bounded, trusted two-task fixture. It relies on a clean
supervisor arena, fixed mappings and one IRQ stack. It has no process
constructor, unmap or TLB shootdown, per-task kernel stacks, FPU state,
user signal delivery, SMP preemption or general-purpose policy.
No default disk-boot path changes. Full Linux acceptance remains HOLD.
