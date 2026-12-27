# HIA exception entry for the disk-init stop owner

The optional `faultgate` profile extends the non-returning stop export to
accept a normalized x86-64 IST1 frame. The default disk-init lane and the
separately selectable `haltstop` profile keep their existing callers.

## Rebuild and select

Use the pinned Hepta input tree and kernel compiler. Add these flags to
the rebuild for the frame-tail lane, replacing `--with-haltstop`.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
    --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" --output "$OUTPUT" \
    --with-boottail --with-frametail --with-faultgate
python3 -I -S -B tests/test_disk_init_fault_gate.py \
    --faultgate-compiler "$OUTPUT/faultgate/compiler-rebuilt-2"
```

In the [frame-tail](disk-init-frametail.md) guest build command, replace
`--haltstop-compiler` with
`--faultgate-compiler "$OUTPUT/faultgate/compiler-rebuilt-2"`.
Keep the trap-stub, boot-tail and frame-tail options. Use a fresh output
directory. Run the same PC/Q35, replay and mutation tests as for frame-tail.

## Native entry contract

The HIA source declares the IST1 top, normalized frame size and two
bounded views in `istgate`. Contract 33 fixes the sole export and forbids
alternate layouts. The linker checks all corresponding addresses, the
previous stop provider, the compiler, the complete native object and
the two continuation owners.

On a trap, the vector stub and hardware leave seven 64-bit words at
`0x440fc8`. A single rel32 jump at `fatal_trap` transfers to the native
export. The compiler tests the incoming RSP without touching a GPR.
The IST1 path disables interrupts, clears DF, saves all 15 GPRs, and
places the four view words in the reserved 32-byte control area. The
common wrapper consumes the view before the nested HIA capture writes
CR2, CR3, CR0 and CR4 over those temporary words. The stack proof counts
the normalized 56 bytes and 19 pushes exactly once, leaving 208 bytes
live across capture and publication.

Boot refusal and callback refusal use distinct, aligned stacks. They
skip the IST1 pushes, preserving the incoming view, status and tag.
The stack walk checks both sides of the conditional and the exact halt.
The CPU campaign requires the bypass on boot refusals and the IST1
branch for a CPL3 UD2. The stopped guest must publish the saved
register frame and control state. Callback refusal is statically checked.

This option removes the assembly register save, fault argument setup
and obsolete fatal-status handler. The assembly jump from the trap
stubs, the boot and callback entry jumps, and other architecture setup
still remain. One synchronous CPL3 vector cannot establish coverage of
all exceptions or asynchronous interrupt nesting.

## Distinct-register fault test

Run the following additional PC and Q35 cases against the same kernel.
Use a separate directory to preserve the ordinary campaign.

```sh
set -- --build "$BUILD" --qemu "$QEMU" --output "$REG_OUTPUT"
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py "$@" --fault-registers-only
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py "$@" --fault-registers-only --replay
python3 -I -S -B tests/test_disk_init_fault_register_controls.py "$@"
```

The CPL3 fixture loads distinct 64-bit values into all 15 non-stack
GPRs before UD2. Their high bits make truncation visible. Checks cover
the vector stub, shared jump, native entry and IST1 branch. The raw
22-word frame and its published copy must match the independent memory
order, the exact fault PC and the original control-register checks.
The negative tests alter each observed GPR and swap every pair of
saved slots in both copies simultaneously.
