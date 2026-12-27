# HIA user-view frame copies

The `hepta.hia.program.viewedge.v1` profile applies the HIA disjoint-edge copy test to the existing user-view compiler. It keeps the exact VM-frame and user-copy signatures, the ABI section, memory checks and borrowing rules from the parent. It does not change payload capacity.

The generated HIA compiler tests every source slot against every destination slot. For a disjoint set, each store preserves every source needed by later moves. A scalar occupies the low word of its own slot. A view uses both words of its own slot. A source can be repeated. A single overlap selects the existing scratch-buffer path for the entire parallel transfer, including loop cycles. Compiler input uses the old path so that the next compiler reproduces the same executable.

## Rebuild and test

Run from the kernel checkout with the pinned authoring checkout and its qualified user-view compiler.

```sh
python3 -ISB tools/rebuild_disk_init_viewedge.py --root "$HEPTA" \
  --userviews-compiler "$USERVIEWS" --output "$BUILD"
python3 -ISB tools/rebuild_disk_init_viewedge.py --root "$HEPTA" \
  --userviews-compiler "$USERVIEWS" --output "$BUILD" --verify
python3 -ISB tests/test_hia_viewedge_copy.py --compiler "$BUILD/compiler-rebuilt-2" \
  --userviews-compiler "$USERVIEWS"
```

## Measured scope

The reference split frame comes from the private semaphore campaign. Recompiling the original header with the new compiler must reproduce the parent object byte for byte. Selecting the new header reduces its x86-64 text from 205,247 to 169,533 bytes. The linked disk image retains the fixed 0x400000 writable boundary. Earlier file profiles keep their original compiler and object identities.

The copy fixture covers 4,096 rotations and 1,025 borrowed views. The frame checks pin both objects and require rejection of a changed VM name, parameter kind, result width and effect signature. These checks do not establish a complete user-memory protection model or whole-kernel ABI compatibility.
