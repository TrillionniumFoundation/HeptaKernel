# Fourteen-value private compiler layout

The anonymous owner checker has a control-flow edge with fourteen values.
An isolated compiler variant extends the private parameter, block and
scratch layout for this edge. External calls retain a four-value cap, at
most six register words and one scalar result. Ordinary metadata remains
unchanged. The profile reserves a 240-byte scratch area with the result at
offset 224, reducing each original private frame by 336 bytes.

```sh
python3 -I -S -B tools/rebuild_disk_init_compact.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" \
  --compact14 --output build/compact14
python3 -I -S -B tools/rebuild_disk_init_compact.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" \
  --compact14 --output build/compact14 --verify
python3 -I -S -B tests/test_disk_init_compact12.py --compact14 \
  --compiler build/compact14/compiler-rebuilt-2
```

The rebuild produced four identical compilers and passed offline verification.
The native test covers all private widths through fourteen, reverses the
block parameters and folds them into one full-width result. It passed 84
calls and five compiler rejections. Offline verification of the four- and
twelve-value builds also passed, along with the previous 72 native calls
and five rejections. This step makes no changes to default guest profiles.
