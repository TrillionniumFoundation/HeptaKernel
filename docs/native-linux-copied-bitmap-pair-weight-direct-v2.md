# Direct copied pair prefix-weight values v2

Original AND and ANDNOT numeric selection, explicit copied two-word
tuples and length 0..128. No real bitmap, owner, page, pointer, device,
allocation decision, configuration or state is accessed or modified.
No default or production change.

The original source, exact private C oracle, independent model and
case roster remain the same as the v1 linked pair candidate. V2
specializes the two-word prefix route instead of calling the generic
four-word prefix provider with two zero trailing scalar words. The
actual existing hweight64 scalar object is reused byte-for-byte.
The old prefix and old pair objects independently rebuild byte-exact,
the old three-object typed graph is separately admitted, and the
complete old machine behavior is replayed in the same run. V2 is a
different native source/object, not evidence that the old connected
machine path changed or passed.

21,744 actual old linked native calls, 21,744 actual new calls and
43,344 original C UBSan calls agree with independent wide math, 72
finite-adapter refusal rows. All 129 prefix lengths and 6,192
same-prefix complementary suffix pairs are unchanged. Newly linked
gate24 two objects/seven typed records/three relocations; old graph
remains three/nine/three. Nine actual compiled semantic mutations
detected, including same-ABI wrong hweight provider; three malformed
graphs refused without output writes; actual loaded new native text
equals linked text.

New direct AND raw 3,528 / conservative 14,704 and ANDNOT raw 3,576 /
14,848, both <=16,384 unchanged strict gate with 1,680/1,536 bytes
headroom. Actual protected 16 KiB host pthread replay all 21,744
new calls with verified 4 KiB caller reserve and two guard faults.
**The old connected v1 remains HOLD** at 17,392 and 17,536;
new direct scalar qualification is not actual kernel deployment
or whole Linux acceptance.

```sh
python3 -B tests/linux_copied_bitmap_pair_weight_direct_v2_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-copied-bitmap-pair-weight-direct-v2.json`.
