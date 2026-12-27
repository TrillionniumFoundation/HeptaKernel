# Relocatable exception vectors

Add `--with-trapbank` to the [startup compiler rebuild](disk-init-start32.md).
Test the compiler alongside the independent HIA constructor.

```sh
python3 -I -S -B tests/test_disk_init_trapbank.py \
    --trapbank-compiler "$OUTPUT/trapbank/compiler-rebuilt-2" \
    --bootstrap-compiler "$BOOTSTRAP_COMPILER"
```

Add `--trapbank-compiler "$OUTPUT/trapbank/compiler-rebuilt-2"` to the
protected-mode startup build. Keep `--trap-stubs` and `--direct-traps`.
Omission retains the prior generated trap table.

Contract 37 binds the 256 slots, hardware error vectors, normalized
56-byte frame and shared IST1 destination. The new native compiler
emits an ELF64 relocatable object. Each local `trap_N` symbol records
its exact instruction span, including the synthetic error word when
needed. Each E9 instruction has an R_X86_64_PC32 relocation with
addend −4 to `native_disk_init_stop_start`. No host assembler emits the
trap instructions, labels or jump displacements.

The original HIA constructor runs independently and supplies a reference
for the code and all offsets. Both ELF images must match its 2,668 bytes
and the 257 directory entries. Host tests link three different layouts,
including a gate immediately after the last stub. The remaining layout
object must have zero executable bytes. The boot proof identifies 758
instructions in the separate vector object, and the fault proof checks
all 256 paths into the gate. IRQ0 still uses its dedicated native handler.

Run both PC and Q35 campaigns and replay each capture. The ordinary UD2
and register-specific UD2 guests exercise vector 6. The remaining vectors
have static coverage only. The layout still uses the assembler to place
data and define storage. Full Linux acceptance remains on hold.
