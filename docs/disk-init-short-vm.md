# HIA boot paging and anonymous VM short forms

Add `--short-vm` and `--short-views-compiler "$OUT/short/compiler-rebuilt-2"`
to use the short address encodings for page table publication, descriptor
construction, anonymous mapping state and shadow pages.

The original four objects remain under `native` at slots 50, 51, 58 and 59.
The compiler must reproduce those objects before making two identical
shortened builds. The native gate admits all four objects. In coordinated
startup, the 8-object prelink bundle must also contain the selected page
table object in the appropriate slot. Both kernel images are checked
against every object in the paging bundle, including the resolved calls.

```sh
python3 -I -S -B tests/test_disk_init_short_vm.py \
  --build "$PARENT" --compiler "$OUT/short/compiler-rebuilt-2" \
  --core-compiler "$CORE"
```

Use a compatibility build as the parent. The test exercises 492 user
paging cases, 309 descriptor cases, 649 anonymous map calls and 313
shadow calls. It checks complete output buffers, invalid extents, guard
pages for descriptor construction and six mapping histories ending in
unmapped shadow tables. It rejects eight modified objects. Native text
shrinks by 6,977 bytes. Full Linux acceptance remains HOLD.
