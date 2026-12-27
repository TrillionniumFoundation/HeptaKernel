# Block-local slots for the HIA disk snapshot

The optional `--slot-tlb-compiler` path requires `--snapshot-start`. Disable `--snapshot-direct` and `--snapshot-copy` for this build. They replace the same startup object. The ordinary kernel-tlb compiler still produces the pinned snapshot import and the split virtio startup object. The new compiler must reproduce the latter byte for byte with its original header before compiling the `hepta.hia.program.slot-tlb.v1` header. The enabled mode changes only local stack offsets and frame sizes in this provider. Privileged operations, wrappers, staged parallel transfers and external calling conventions remain in place.

## Build

Use Hepta commit `f33d8da316de8fdf27b504371f1a5310997ff548` for `HEPTA` and `565ee9bb13c06e6aaf748611747617379b76c4c2` for `KERNEL_HEPTA`. The kernel source checkout contributes the eleven files enumerated by `compatibility/hia-short-views/slot-tlb-lock.json`. The original native compiler comes from `compatibility/hia-kernel-toolchain-lock.json`.

```sh
python3 -ISB tools/rebuild_disk_init_slot_tlb.py \
  --root "$HEPTA" --kernel-source-root "$KERNEL_HEPTA" \
  --kernel-compiler "$KERNEL" --output "$OUT"
python3 -ISB tools/rebuild_disk_init_slot_tlb.py \
  --root "$HEPTA" --kernel-source-root "$KERNEL_HEPTA" \
  --kernel-compiler "$KERNEL" --output "$OUT" --verify-only
python3 -ISB tests/test_disk_init_slot_snapshot.py \
  --build "$IMAGE" --slot-tlb-compiler "$OUT/compiler-rebuilt-2"
```

`OUT` must be fresh for the first command. `IMAGE` denotes a completed image directory with `--snapshot-start`. Add `--slot-tlb-compiler "$OUT/compiler-rebuilt-2"` to the existing boot or compatibility build invocation. Without this option the original object and evidence remain selected. The compiler producer and three native successors all emitted the same executable, SHA-256 `7fd669f2df202892d4fb9e14852f8de02818579c340d8080801f9986bc10206b`.

## Bounds of the check

The compiler retains the baseline limits and the 2 MiB scratch mapping. The block counter rejects nonconsecutive local definitions. Type, ownership and origin checks continue to use logical IDs. Each block begins at slot zero and the staged transfer writes successor parameters beginning at zero. Self-calls use the entry parameter slots.

For the pinned snapshot, the proof checks 5,530 instructions, 394 branches and 12,859 predecessor states across 34 frames. Every local load must reach the corresponding store on every incoming path. There are 1,214 loads and 1,135 stores. The checker also compares alias code, symbol positions, every call target and return offset, and the loaded text of both guest images. Fifteen frames shrink, with the largest falling from 2,688 to 1,328 bytes. The text remains 35,061 bytes. All predecessor artifacts and the four `slot-snapshot.*` files must remain available for replay.

The host test exercises 1,920 invalid public inputs across the two objects and rejects 25 evidence or instruction mutations. Only the guest executes the accepted tuple and the privileged disk path. These checks apply to one fixed build. General compiler qualification, unrestricted device support and full Linux acceptance remain open.
