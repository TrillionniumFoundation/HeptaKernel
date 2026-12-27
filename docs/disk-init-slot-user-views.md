# Block-local HIA UserViews stack slots

The optional compiler reuses a private stack slot only between basic
blocks. Each logical variable keeps its original type, origin and loan
records. The compiler checks that IDs within each block are consecutive.
It continues to reject reads of variables from other blocks. The block
parameters occupy the first slots in the successor frame. An edge whose
later source could be overwritten by an earlier destination stages all
values in scratch before writing any parameter. Every view retains both
its pointer and length.

Rebuild from the pinned UserViews producer. Use the short UserViews
compiler from [the preceding build](disk-init-short-user-views.md) for
the original addressing proof.

```sh
python3 -I -S -B tools/rebuild_disk_init_slot_user_views.py \
  --root "$HEPTA" --userviews-compiler "$USER_VIEWS" --output "$OUT/slot-user"
python3 -I -S -B tools/rebuild_disk_init_slot_user_views.py \
  --root "$HEPTA" --userviews-compiler "$USER_VIEWS" --output "$OUT/slot-user" --verify-only
python3 -I -S -B tests/test_disk_init_slot_user_views.py \
  --build "$PARENT" --short-user-views-compiler "$OUT/short-user/compiler-rebuilt-2" \
  --slot-user-views-compiler "$OUT/slot-user/compiler-rebuilt-2"
```

The host test requires a compatibility build with a split file profile.
Add `--slot-user-views-compiler "$OUT/slot-user/compiler-rebuilt-2"`
to an existing `--short-user-views-compiler` build to select the new
object. Three intermediate objects and programs are archived under
`short-user-views/slots`. The selected object remains at index 75.

The checker aligns complete instruction streams for the two staged
programs. It accounts for every frame probe, scratch word, jump, call,
relocation and public symbol. For each corresponding pair of local
loads, it follows all predecessor paths until either word is written.
That store must define both words. The checker rejects a load reachable
from an entry without a defining store. Separate comparisons establish
the original and selected parallel copies. The ordinary non-overlap
check stays enabled for the original. The selected copy additionally
permits an in-place transfer when earlier stores cannot affect it.

For `pipe_vmsplice`, the largest private allocation drops from 23,472
to 2,496 bytes. The full syscall and callback bounds drop from 70,384 to
48,800 bytes in the 125-object configuration. The slot's text shrinks
from 155,055 to 131,649 bytes. The selected path retains the original
UserViews contract and all 53 external calls. The 4,096 host view swaps
exercise both the staged and direct paths. Full Linux acceptance remains
HOLD.
