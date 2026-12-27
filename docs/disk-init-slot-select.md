# Block-local HIA select bridge

Both the plain and edge forms of the select dispatcher can now use the
same smaller private frame layout. The isolated HIA compiler adds only
`slotdis` and `slotedge` payload headers. Its own source uses the
existing layout. The authoring input has 9,985 operations, within the
unchanged 10,000-operation compiler limit.

```sh
python3 -I -S -B tools/rebuild_disk_init_slot_views.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$OUT/slot"
python3 -I -S -B tools/rebuild_disk_init_slot_views.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$OUT/slot" --verify-only
python3 -I -S -B tests/test_disk_init_short_select.py \
  --build "$PARENT" --compiler "$OUT/short/compiler-rebuilt-2" \
  --slot-views-compiler "$OUT/slot/compiler-rebuilt-2"
```

Use a compatibility build that already includes select as the host-test
parent. Add `--slot-views-compiler "$OUT/slot/compiler-rebuilt-2"` to a
`--short-select` build to opt in. The original select programs, both
short predecessors and both slot programs have locked digests.

The [block-local proof](disk-init-slot-user-views.md) follows 8,542
loads through 158,549 predecessor states. It checks 1,801 branches and
seven external calls. The disjoint and edge variants converge to a
single 131,561-byte text section. In the edge configuration this saves
25,304 bytes over the short select bridge. The largest private allocation
falls from 12,736 to 1,792 bytes. Full Linux acceptance remains HOLD.
