# Activate descriptor tables and admit memory from a single HIA call

The optional `--admit-compiler` requires the descriptor, capture and core
compilers. The builder keyword is `admit_compiler`. The separate calls
remain available when the option is omitted.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/admission \
  --with-admitcall
admit=build/admission/admitcall/compiler-rebuilt-2
boot=build/admission/bootcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_descriptor_admit.py \
  --admit-compiler "$admit" --descriptor-compiler "$boot" \
  --capture-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/descriptor-admit \
  --compiler "$KERNEL_TLB" --admit-compiler "$admit" --descriptor-compiler "$boot" \
  --capture-compiler "$DISJOINT" --core-compiler "$CORE"
```

## Roots and order

The first native caller receives the supervisor identity view ending
immediately after the read-only 2,136-byte descriptor request, the same
high loader view and a writable span from the GDT up to the boot stack.
Assembly derives the last size from the actual BSP stack pointer and the
unchanged stack reservation. The caller checks the readable bounds and
exact writable extent before accessing storage. The adapter binds these
ranges, the complete descriptor request and all 256 vector addresses to
both loaded images.

The owner lends only the request, the 4,248-byte IDT and TSS region and
the 72-byte GDT to the original descriptor coordinator. A refusal exits
before memory admission. Once these loans end, HIA lends the low first
MiB, the high loader view and the original 184,240-byte writable span
starting at the boot request to the unchanged capture coordinator.
Every returned diagnostic retains all 64 bits.

## Evidence

Admit-call contract 16 uses `.hia.dabi` with magic `HIAADW01`. The 36-byte
privileged import must match the complete name, signature and effects.
The profile checks the first 32 bytes and the remaining four separately,
after requiring the exact total length. Negative compiler tests change
each byte, truncate and extend the name, and change types and effects.

The full ten-profile rebuild passed 70 native runs and offline replay.
The host suite passed 437 checks with guarded buffers, the original HIA
capture entry and instrumented activation and admission providers.
The combined guest has 116 native objects, 159 external calls and nine
assembly calls. The new call bound is 15,792 bytes, leaving the boot
peak at 20,176 bytes. All four stack proofs, 20 fresh PC and Q35 boots,
558-call replay and 1,434 negative checks passed. The earlier profile
also passed its 538-call replay and controls. Full Linux acceptance
remains on hold.
