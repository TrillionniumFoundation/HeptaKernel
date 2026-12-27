# Building the disk-init runtime from HIA

Add `--source-runtime` to a kernel-link build with all three entry
compilers, the existing startup compilers, and both short view compilers.
The paths for the entry profiles are described in
[disk-init-native-sources.md](disk-init-native-sources.md).

The builder produces all 102 original objects before applying the selected
replacements. It constructs 38 with the existing native source owner and
64 with the predecessor builder. It uses the original program headers for
the predecessor builds, including the usercopy and VM frame inputs.
Three providers are replaced in place, so the builder retains copies of
the original frame bridge, usercopy frame and stop entry.

The 28,652-byte file `tools/disk_init_runtime102.json` records the original
file order, digests, exports, direct call targets, resident roots and linker
script identity. It contains no object bodies. The builder uses
`arch/x86_64/disk_init_boot.ld` and checks its digest against this inventory.
The archive digest recorded in the report identifies the historical
reference for the ABI inventory. The build does not open that archive.
The existing archive-backed path remains available without `--source-runtime`.

## Independent comparison with the reference

The following test requires the historical archive. It first produces the
objects and script, then opens the archive for a direct comparison. The
test also regenerates every field of the ABI inventory from the original
report. To compare a completed build as well, add `--image "$BUILD/image"`.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_native_predecessors.py \
  --kernel-compiler "$KERNEL" --disjoint-compiler "$DISJOINT" \
  --anon-compiler "$ANON" --resource-compiler "$BOOT" \
  --timer-compiler "$TIMER" --native-entry-compilers "$ENTRIES" \
  --short-user-views-compiler "$SHORT_USER" --short-vm-views-compiler "$SHORT_VM"
```

The snapshot-copy build selected 125 provider objects after replacement.
Its two guest images and combined host library matched the archive-backed
build byte for byte. This comparison covers the selected disk-init
runtime. It retains the qualified compiler and inspection tool
dependencies. Full Linux acceptance remains on hold.
