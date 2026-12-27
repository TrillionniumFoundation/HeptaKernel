# Block-local split file providers

Add `--slot-file-ops` to a build using `--short-file-ops`, `--short-select`
and [the slot compiler](disk-init-slot-select.md). This option acts on
the selected split file providers at index 102 and above. The usercopy
frame at index 75 remains independently selectable.

```sh
python3 -I -S -B tests/test_disk_init_slot_file_ops.py \
  --build "$PARENT" --short-views-compiler "$OUT/short/compiler-rebuilt-2" \
  --slot-views-compiler "$OUT/slot/compiler-rebuilt-2"
```

Use a compatibility build with the corresponding file profile as the
test parent. The builder obtains each predecessor from the selected
profile's source and object locks. It reproduces the predecessor, then
checks both addressing modes, the assignments of individual stack words,
the two parallel-copy forms, all ABI records and the external calls. The
linked objects and the archived inputs are both verified on replay.

For `pipe_vmsplice`, the five providers cover file, metadata, process,
accounting and event operations. Their text shrinks by a further 87,322
bytes over the short file providers. Full Linux acceptance remains HOLD.
