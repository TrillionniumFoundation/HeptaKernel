# Short HIA select frame

`--short-select` selects short addressing modes for the existing select
and pselect6 frame. Supply `--select`, `--short-views-compiler` and the
normal compilers for the selected file profile. Both the original disjoint
frame and the later edge frame have independently pinned predecessor and
candidate digests.

```sh
python3 -I -S -B tests/test_disk_init_short_select.py \
  --build "$SELECT_PARENT" --compiler "$OUT/short/compiler-rebuilt-2"
```

Use a verified compatibility build that includes select as the parent.
The test compiles both original forms, reproduces their digests and
compiles both shortened forms twice. It independently checks all
instructions, branch targets, ABI records, symbols, seven external calls
and the full linked bodies. The guest also verifies every byte against
both linked kernel images.

The original frame remains in `native/026-frame-bridge.o` and the selected
frame is `short-select/026-frame-bridge.o`. The compatibility manifest
identifies the selected frame while retaining the original input digest.
The standard variant shrinks from 216,899 to 199,467 bytes. The edge
variant shrinks from 174,297 to 156,865 bytes. Full Linux acceptance
remains HOLD.
