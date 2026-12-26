# Read the disk and prepare the import in HIA

The optional `--snapshot-compiler` replaces the assembly sequence calling
the snapshot reader and the import observer. The new HIA entry takes the
runtime address and its length. Both must match the pinned 0x400070,
512-byte observation before any device access. It requests 8,192 sectors
from sector zero at 0x800000, with the original 1,000,000-poll budget.

Only a successful snapshot publishes phase 4 at runtime +16 and increments
the u64 import count at +56 with wraparound. Nonzero statuses are returned
unchanged to the assembly fatal guard. The existing ext2 importer receives
the original six arguments after that guard. The implementation assumes
the original single boot CPU, disabled interrupts and device reservation.

## Reproduction

Use the variables in [descriptor activation](disk-init-descriptor-activate.md).
The new entry uses the same kernel-tlb compiler as the boot observer and
can also be selected independently for the image checks.

```sh
python3 -I -S -B tests/test_disk_init_snapshot_import.py \
  --snapshot-compiler "$KERNEL"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --output build/snapshot
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/snapshot --output build/snapshot-guests --qemu "$QEMU" \
  --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/snapshot --output build/snapshot-guests --qemu "$QEMU" \
  --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/snapshot --output build/snapshot-guests
```

## What the checks cover

The builder must reproduce object 036 from the exact snapshot and driver
sources. It compares all 32,655 bytes of the private snapshot and driver
code with the new native object. Both previous entries, 036 and 096,
remain pinned but leave the boot call graph. The builder checks machine
code through the ext2 argument setup and reruns all four stack proofs.
With the options above and the original frame the result has 107 native
objects, 139 external native calls and 24 direct assembly calls. The new
path needs 12,800 bytes. The peak stays at 20,272 bytes.

The guarded host test substitutes a recording device driver and checks
the native caller prefix against the actual production object. It exercises
128 single-bit argument changes, five full transfers and 66 device
refusals. The failure cases include short capacity, initialize, submit,
poll and exact timeout. Invalid arguments cannot access the control or
runtime pages. On these refusals the runtime and snapshot pages remain
inaccessible.

The guest runner automatically adds a read-only disk shortened by one
sector for each board. The trace must reach the private reader and return
−22 without invoking the importer. The stopped observation must show
capacity 8,191, phase 3 and zero import attempts. Normal disks report
8,192 sectors, while memory refusals leave capacity and import count
zero. The 14-boot PC and Q35 suite checks 202 calls and 106 negative
controls. The default image and full Linux acceptance gates stay unchanged.
