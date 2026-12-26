# Read the disk snapshot after device admission in HIA

The optional `--snapcall-compiler` moves the snapshot call and success
guard into the resource coordinator. It requires `--resource-compiler`,
`--core-compiler` and `--snapshot-compiler`. The snapshot starts only
after memory setup, paging, CR3 reload, PIC masking and device preparation
all return zero. The assembly path tests the combined 64-bit result
once before the ext2 import.

The HIA body passes the live 512-byte runtime view and 256-byte device
view to the kernel-tlb reader. The reader validates the four physical
arguments before accessing the device. The original 32,655-byte snapshot
and driver implementation is retained byte for byte. An unsuccessful
read preserves the full status and leaves import phase and count alone.
This uses the original one-CPU, interrupts-disabled startup interval.

## Toolchain and contracts

The new profile has magic `HIASNW01`, section `.hia.sabi` and contract
12. Its compiler accepts only three privileged imports. The existing
CR3 reload and PIC mask signatures stay fixed. The snapshot reader
must declare both mutable views, a u64 result and privilege, atomic,
read, write and trap effects. The atomic bit is 32 in this profile.
The compiler adds no new hardware instructions to the caller language.

The old resource object is regenerated as a reference. The native
admission gate still checks all eight ordinary providers in its closure.
The linked caller and terminal replace the two previous objects in
their original positions. The build checks seven Snap-call records,
six relocations, the three ordinary signatures, compiler and object
hashes and both linked metadata sections. General mixed-profile
admission and full Linux acceptance remain open.

## Reproduction

Use the variables from [page publication](disk-init-pages-loader.md).
Run the host coordinator test a second time without `--resource-phase`
to exercise the other admission path.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles-snapshot \
  --with-anon --with-timer --with-loader --with-snapcall
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles-snapshot \
  --with-anon --with-timer --with-loader --with-snapcall --verify
PAGES=build/profiles-snapshot/loadcall/compiler-rebuilt-2
SNAP=build/profiles-snapshot/snapcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_snapshot_import.py \
  --snapshot-compiler "$KERNEL" --snapshot-views
python3 -I -S -B tests/test_disk_init_resource_snapshot.py \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --snapshot-compiler "$KERNEL" --snapcall-compiler "$SNAP" --resource-phase
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --snapcall-compiler "$SNAP" --anon-compiler "$ANON" --anon-context --loader-compiler "$KERNEL" \
  --pages-compiler "$PAGES" --timer-roots --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --stop-compiler "$BOOTCALL" --output build/drive
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/drive --output build/drive-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/drive --output build/drive-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/drive --output build/drive-guests
```

## Checks

The six-profile compiler build executes 42 native runs and verifies
the saved products. Both coordinator variants pass 432 host cases each,
including 144 earlier startup refusals, 80 I/O failures, 16 successful
reads and 192 malformed lengths. Eleven invalid compiler inputs and
2,272 individual metadata changes are rejected per variant. The
two-view reader passes 327 guarded host cases with a recording device
driver. The previous reader's 199 cases still pass.

The integrated original-frame build has 111 native objects, 148
external calls and 17 direct assembly calls. The resource subtree
uses 20,176 bytes including its return address. The boot peak remains
20,272 bytes and all four stack checks pass. Sixteen PC and Q35 boots
and their replay check 326 calls, with 329 negative controls. The
smaller resource and snapshot combination also passes ten fresh
boots and replay with 116 calls. Default boot remains unchanged.
