# Transfer the user context request in HIA after alias retirement

The optional `--loader-compiler` extends [context construction](disk-init-anon-context.md).
A kernel-tlb entry owns the sequencing from the last ELF page write to
the first anonymous-memory call. It checks the 80-byte extent, eight-byte
alignment and resident range before making any memory access. The linked
x86 call site passes the precise read-only request address. The HIA entry
binds the four fixed roots for the paging request, page tables, retirement
receipt and state, then calls the original alias retirement code.

A successful return permits twenty 32-bit transfers into the dedicated
slot at 0x400270. Every nonzero status passes unchanged to the fatal
guard. Both the assembly copy loop and its register setup disappear.
The initializer still borrows the mirror read-only after preparing the
user stack. This path assumes the established one-BSP, interrupts-off
boot interval and identity-mapped resident storage.

## Reproduction

Use the variables from [the tagged stop path](disk-init-stop-outcome.md).
The new option requires `--anon-compiler` and `--anon-context`. Other
compiler options below select the integrated campaign.

```sh
python3 -I -S -B tests/test_disk_init_loader_context.py --loader-compiler "$KERNEL"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --anon-context --loader-compiler "$KERNEL" \
  --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --stop-compiler "$BOOTCALL" --output build/loader
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/loader --output build/loader-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/loader --output build/loader-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/loader --output build/loader-guests
```

## Evidence and limits

The build reproduces object 099 and checks all 25,754 bytes of its
private retirement body against the integrated object. The host suite
uses the identical transfer code and a recording retirement substitute.
It covers 74 invalid input shapes, 120 refusals with inaccessible request
and destination pages, and 15 successful copies.

With the original frame, the combined build links 110 native objects,
145 external native calls and 19 direct assembly calls. The loader
subtree uses 10,192 bytes including the call. All four stack proofs
pass, with a boot peak of 20,272 bytes. The PC and Q35 campaign checks
318 calls across 16 fresh boots and offline replay. It observes the
private retirement and handoff returns, retirement receipt, all five
cleared page table entries and the context mirror. The 281 rejection
checks include altered call order, register values, linked roots and
individual receipt or page table words.

The previous context path retains its x86 transfer when the option is
absent. Default boot and full Linux acceptance remain unchanged.
