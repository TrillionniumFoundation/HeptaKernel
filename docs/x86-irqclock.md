# Native interruptible kernel frames

The original kernel-frame operation rejects RF in saved RFLAGS. The
pinned emulator can deliver IRQ0 with saved flags 0x10202. A separate
irqclock profile admits this architectural resume bit and requires IF
in the interrupted frame. IF must be clear while the gate runs. The
original kernel compiler and its object fingerprints remain unchanged.

The dedicated profile accepts just one exported, no-argument operation
followed by a trap. The gate pushes all 15 general purpose registers,
uses the no-error-code hardware frame beneath them, clears DF, and checks
the complete integer frame before dispatch. Its callback receives a
pointer to the 160-byte frame and returns that same pointer. R12 retains
the original address through the SysV call. A different result traps.
The saved RFLAGS mask is 0x10ad7 with 0x202 required. CS and SS must be
0x18 and 0x10. Resume RIP, interrupted RSP and the frame need low canonical
addresses. Stack alignment is 16 bytes. The checks are repeated on return
before restoring registers and IRETQ.

The caller is responsible for the IDT, an exclusive mapped stack with
sufficient headroom, GS base, a trusted SysV callback and the absence of
nested faults. Integer state only. The pointer check does not prove
callback correctness or detect legal in-place mutations.

Use the Hepta revision and 44 authoring inputs pinned in
compatibility/hia-irqclock-toolchain-lock.json. From the repo root run

```sh
python3 -I -B -S tools/rebuild_hia_irqclock.py --root "$HEPTA" \
  --kernel-compiler "$KERNEL_COMPILER" --output "$CLOCK"
python3 -I -B -S tools/rebuild_hia_irqclock.py --root "$HEPTA" \
  --kernel-compiler "$KERNEL_COMPILER" --output "$CLOCK" --verify
python3 -I -B -S tests/test_hia_irqclock.py --root "$HEPTA" \
  --compiler "$CLOCK/compiler-rebuilt-2" --kernel-compiler "$KERNEL_COMPILER" \
  --gate "$CLOCK/clock-entry.o"
```

The build checks five generations with an empty lookup path. The
independent GNU assembler oracle covers the 529 bytes starting at the
exported symbol. Qualification also checks ten malformed inputs and two
byte-identical legacy objects. This is a bounded entry ABI experiment.
No task selection or address-space change occurs in this gate.
