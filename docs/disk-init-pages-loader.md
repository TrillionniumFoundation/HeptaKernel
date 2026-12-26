# Populate ELF pages and retire loader aliases in one HIA call

With `--pages-compiler`, Load-call HIA takes ownership of the two
consecutive assembly calls that populate the ELF pages and retire the
loader aliases. The CPU still passes three views and checks a single
64-bit result. The option requires the [context transfer](disk-init-loader-context.md)
and leaves all earlier profiles available.

The early view at 0x400070 now covers 600 bytes. The first 512 bytes
are lent to the original page coordinator. The 80-byte context mirror
and a linker-initialized request pointer follow. The late view starts
at 0x4c11d0 and spans 66,792 bytes. The last view covers the five
temporary loader pages at 0x610000.

1. The HIA owner checks all three extents, lends the runtime prefix to
   the original coordinator at object 084 and ends the loan.
2. A page failure returns immediately. The owner passes only the early
   and late views to the privileged loader terminal on success. The
   five-page alias view is never accessed again.
3. The terminal verifies the fixed addresses and extents before
   reading the request pointer. The preceding loader checks still
   apply. A failed retirement leaves the request mirror untouched.

The immutable context request remains in read-only storage. The
linker initializes the address slot in writable resident storage.
Both ELF images bind its precise value. QEMU reads it again on every
success and refusal path. This assumes one boot CPU with interrupts
disabled and the existing resident memory layout.

## Compiler and ABI

The opt-in compiler uses a separate `.hia.labi` section, magic
`HIALDW01` and contract 11. Its only allowed privileged import is
`native_disk_init_loader_views(mutbuf,mutbuf)` returning one u64 with
privilege, read, write and trap effects. The ordinary page provider
retains contract 1. The build checks its exported signature, the
kernel-tlb terminal hash, all three caller records, both relocations
and both linked metadata sections. This is an exact binding for this
graph. A general mixed-profile prelink gate remains open.

## Reproduction

Follow the [compiler input instructions](disk-init-compiler-rebuild.md).
Set HEPTA to that pinned source tree, KERNEL to the kernel-tlb compiler
and use the remaining variables from [loader context](disk-init-loader-context.md).
Choose an unused output directory for the fresh compiler build.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles-pages \
  --with-anon --with-timer --with-loader
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles-pages \
  --with-anon --with-timer --with-loader --verify
PAGES=build/profiles-pages/loadcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_pages_loader.py \
  --loader-compiler "$KERNEL" --pages-compiler "$PAGES"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --anon-context --loader-compiler "$KERNEL" \
  --pages-compiler "$PAGES" --timer-roots --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --stop-compiler "$BOOTCALL" --output build/pages
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/pages --output build/pages-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/pages --output build/pages-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/pages --output build/pages-guests
```

## Verification scope

The five-profile build performs 35 native compiler runs. The new
compiler reproduces its binary through three successive rebuilds.
The host harness substitutes a recording page provider and the inner
privileged retirement provider. It checks 458 malformed inputs, 450
page failures, 75 retirement refusals and 15 successful copies. Eight
forbidden compiler inputs and 992 individual metadata byte changes
are rejected.

The original-frame build links 111 native objects, 147 external calls
and 18 direct assembly calls. The new subtree uses 14,304 bytes,
including the return address. The boot peak stays at 20,272 bytes
and all four stack analyses pass. The 16 PC and Q35 boots and offline
replay check 326 calls. The suite verifies 320 rejection cases including
incorrect page aliases, missing or reordered calls, corrupt receipts
and high-bit status changes. Default boot and full Linux acceptance
remain unchanged.
