# Block-local VFS, I/O and VM providers

Use the [slot compiler](disk-init-slot-select.md) and the original
short compiler. The standalone test covers all 40 providers.

```sh
python3 -I -S -B tests/test_disk_init_direct_edges.py \
  --compiler "$OUT/short/compiler-rebuilt-2" --core-compiler "$CORE" \
  --edge-compiler "$EDGE" --slot-views-compiler "$OUT/slot/compiler-rebuilt-2"
```

Add `--slot-providers` to a compatibility build with `--direct-edges`,
`--short-select` and `--slot-views-compiler "$OUT/slot/compiler-rebuilt-2"`.
The option replaces the direct VFS providers and any selected short
I/O and VM groups. Omitting it retains the direct providers.

The builder retains the original objects and programs, the short forms,
the direct forms and the two staged representations used by the
[slot checker](disk-init-slot-user-views.md). A separate lock records
both input pairs, all 40 selected digests, and the HIA admission receipts
for VFS, VM and all four I/O ownership variants. The I/O admission uses
the selected VFS dependencies. The linked paging graph uses the selected
paging object. The guest checks each loaded provider in both images.

| Group | Providers | Code bytes removed from the direct group |
| --- | ---: | ---: |
| VFS | 25 | 87,368 |
| I/O | 11 | 18,205 |
| VM | 4 | 11,529 |

The four supported VFS owner configurations load identical code. The host
campaign covers 4,336 directed, 282 persistent and 81 guarded calls per
configuration, plus 48,526 I/O and 1,763 VM calls. It rejects 262 altered
inputs. Full Linux acceptance remains HOLD.
