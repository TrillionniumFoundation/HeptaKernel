# Block-local slots for the VM frame

The anonymous memory path exports initialization, syscall and user-frame entry points through object 63. The existing shortened VM compiler and its staged and direct outputs remain available. Adding `--slot-vm-views-compiler` to a build with `--short-vm-views-compiler` selects the block-local variant.

## Rebuild and test

```sh
python3 -ISB tools/rebuild_disk_init_slot_vm_views.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output "$OUT"
python3 -ISB tools/rebuild_disk_init_slot_vm_views.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output "$OUT" --verify-only
python3 -ISB tests/test_disk_init_short_vm_frame.py --build "$BUILD" \
  --compiler "$SHORT_VM" --slot-vm-views-compiler "$OUT/compiler-rebuilt-2"
```

Use the same pinned Hepta inputs and kernel compiler as for `tools/rebuild_disk_init_short_vm_views.py`. Supply a fresh `OUT` directory and a complete compatibility build with the block-local PMM page and ownership providers. `SHORT_VM` is the previously qualified shortened VM compiler. The 10 native compiler runs reproduce both VM profiles. The new compiler SHA-256 is `82eac837f2bea7b22095b9e155522960930bc825c12700f6a379241fc08d5b13`.

The checked VM object retains exactly 10 ABI records, 11 relocations and the two permitted privileged terminal imports. The proof follows 95,187 predecessor states. It checks 799 branches and remaps 3,410 local loads and 2,587 stores. Of 44 stack frames, 25 shrink. One page probe is no longer needed. The direct stage removes 686 copied words on 134 transfers. Both the original and new source variants and objects must remain available for verification.

The host suite runs 532 coordinator calls, 272 routing tests and 11 negative controls. It supplies ordinary HIA test doubles for privileged terminals. The 125-object guest using all previous slot modes and the slot snapshot has a peak of 17,920 bytes on the syscall and callback paths, down from 24,880 bytes. Boot and fault peaks remain 13,680 and 3,984 bytes. Full Linux acceptance remains on hold.
