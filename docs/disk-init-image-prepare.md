# Prepare the boot image from four disjoint HIA views

Add `--image-compiler` to the [compact fetch](disk-init-compact-fetch.md)
build with `--import-request`, `--import-block-size`, `--compact-fetch`
and `--pages-compiler`. Python callers pass `image_compiler`. Omit the
option to retain the two independent assembly calls and their proofs.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/image-tools \
  --with-anon --with-loader --with-imagecall
image=build/image-tools/imagecall/compiler-rebuilt-2
pages=build/image-tools/loadcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_image_prepare.py \
  --image-compiler "$image" --pages-compiler "$pages" --import-compiler "$COMPACT"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/image \
  --compiler "$KERNEL_TLB" --image-compiler "$image" --pages-compiler "$pages" \
  --core-compiler "$CORE" --exec-compiler "$DISJOINT" --import-compiler "$COMPACT" \
  --import-request --import-block-size --compact-fetch --loader-compiler "$KERNEL_TLB" \
  --anon-context --anon-compiler build/image-tools/anoncall/compiler-rebuilt-2
```

## Transport and stack policy

Contract 18 uses `.hia.jabi` with magic `HIAIMW01`. Only this profile
accepts the new exported signature. The read-only disk and mutable early
and late buffers use the first six SysV integer registers. The fourth
mutable view contains the 20,480 bytes of writable loader aliases at
`0x610000`. It occupies two caller-owned stack words. No view spans
the physical gaps between the buffers. All imported calls retain their
six-register limit. Only the exact page coordinator can request privilege.

The image owner checks the page extent before calling the import and exec
coordinator, which validates the other three extents. Only exact zero
allows the page coordinator to borrow the first 600 bytes of early state.
Its return includes the result of retiring the writable aliases. Every
refusal preserves the complete 64-bit return value.

Private calls and block transfers admit at most four values and one scalar
result. Their scratch area uses 80 bytes. The public wrapper retains 128
bytes. The boot proof requires the exact two pushes, unique direct caller,
full relocated wrapper, two 64-bit reads at fixed offsets from RBP and
restoration of both words before testing the result. It checks both loaded
images and rejects branches into the argument or return sequence. Every
other frame access passes through the existing stack checks.

## Verification

The twelve-profile compiler rebuild passed 84 native runs and offline
verification. The host test passed 1,224 cases covering lengths, refusal
ordering, the real page coordinator with host doubles, and compiler
rejections. The combined profile uses 118 objects, 163 native external
calls and seven assembly calls. The boot bound is 20,384 bytes with all
arguments and return addresses included. The existing multiplier and
reserve require 65,248 of 65,536 bytes. Fault, syscall and callback bounds
remain 4,000, 57,904 and 57,904 bytes.

The PC and Q35 campaign passed 20 fresh boots, replay of 606 calls and
1,949 negative checks. QEMU records the public and private entry points,
including the stacked length in RAX and the public wrapper's frame and
argument slots. Page setup receives the exact alias address and length.
The prior 592-call campaign passed replay and controls with the option
omitted. Full Linux acceptance remains on hold.
