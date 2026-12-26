# Early descriptor, memory, device and disk startup

The opt-in Early-call entry combines [descriptor admission](disk-init-descriptor-admit.md)
with resource startup and its snapshot. It requires a compact memory
coordinator, the HIA phase writer and the snapshot-capable resource caller.
Omitting `--early-compiler` retains the separate transports.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/early-tools \
  --with-admitcall --with-snapcall --with-earlycall
early=build/early-tools/earlycall/compiler-rebuilt-2
admit=build/early-tools/admitcall/compiler-rebuilt-2
snap=build/early-tools/snapcall/compiler-rebuilt-2
boot=build/early-tools/bootcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_early_start.py \
  --early-compiler "$early" --admit-compiler "$admit" --snapcall-compiler "$snap"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/early \
  --compiler "$KERNEL_TLB" --core-compiler "$CORE" \
  --admit-compiler "$admit" --descriptor-compiler "$boot" \
  --early-compiler "$early" --compact-memory-compiler "$COMPACT" \
  --resource-compiler "$boot" --capture-compiler "$DISJOINT" --resource-phase \
  --snapcall-compiler "$snap" --snapshot-compiler "$KERNEL_TLB"
```

## Native contract

The isolated profile uses contract 19 in `.hia.yabi` with magic
`HIAERW01`. The first three views cover low read-only memory, the
high read-only window and the writable area from the GDT to the bottom
of the boot stack. The incoming stack words carry two more mutable
views, the 464-byte paging journal and the 256-byte device control area.
The wrapper reads those words only at RBP offsets 16, 24, 32 and 40.
They are passed after capturing the original stack top. The public
wrapper reserves 144 bytes. Private calls and block edges permit five
values and one scalar result.

The HIA entry checks the journal and control sizes before invoking
descriptor admission. Only exact zero allows the resource coordinator
to borrow the startup area starting 80 bytes after the GDT. It retains
the atomic effect of the pinned disk reader. The 33-byte descriptor
import requires its exact length, first 32 bytes and final byte. The
profile adds no hardware opcodes.

## Verification

The compiler rebuild and offline verification covered 13 profiles and
91 native executions. The host suite passed 1,305 cases including
75 rejected source changes. It links the HIA admission coordinator
against host-only table, memory and resource probes.

The combined profile uses 119 objects, 165 external native calls and
six direct assembly calls. The early bound including all incoming
words and call overhead is 20,320 bytes. The overall boot peak remains
20,384 bytes with [image preparation](disk-init-image-prepare.md)
enabled. It requires 65,248 of 65,536 bytes under the existing reserve.
The fault, syscall and callback bounds remain 4,000, 57,904 and
57,904 bytes.

PC and Q35 passed 20 fresh boots, 676 replayed calls and 2,276 negative
checks. CPU checks include the original argument registers, private
wrapper frame, both provider entries and returns, descriptor state and
full-width errors for low memory and a short disk. The previous 642-call
profile passed replay and controls. Full Linux acceptance remains on hold.
