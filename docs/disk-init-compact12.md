# Compact frames for wider private HIA calls

The separate `hepta.hia.program.compact12.v1` profile permits at most
12 private values. This accommodates the larger block signatures in
the ext2 importer and the user memory claim path. Public functions
retain the original compact four-value limit and the existing six
integer register lanes. No tuple result, privileged import or new
hardware operation is enabled.

```sh
python3 -I -S -B tools/rebuild_disk_init_compact.py --compact12 \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output build/compact12
python3 -I -S -B tools/rebuild_disk_init_compact.py --compact12 --verify \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output build/compact12
python3 -I -S -B tests/test_disk_init_compact12.py \
  --compiler build/compact12/compiler-rebuilt-2
```

Each private scratch area holds twelve 16-byte argument slots and one
16-byte result slot. The 208-byte area reduces the legacy private frame
by 368 bytes. The explicit `slots=12` inspection path requires this
profile's exact header, checks both frame sizes and decodes private
argument and result addressing. Omitting `--compact12` and the slots
argument preserves the original four-value compiler and inspection.

The native compiler seed and three successor rebuilds were identical,
and offline validation passed for both compact compilers. The host test
passed 72 runs through private calls and reversed block transfers of
widths one to twelve, plus five rejection cases. The source comparison
also matched 128 direct calls each in the boot importer and user memory
claim objects. Whole-kernel stack and guest qualification remains a
separate step. Full Linux acceptance remains on hold.
