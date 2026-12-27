# Optional HIA short encodings for the VFS group

The disk-init candidate accepts `--short-views-compiler` together with
`--core-compiler`. Omission keeps the selected parent providers. This
changes the instruction encoding only. The result still requires the
original x86-64 ABI, six-register contract, prelink admission, image pair,
stack bounds and boot trace checks. Full Linux acceptance remains HOLD.

## Rebuild

Use the same pinned Hepta tree as the disk-init compiler restore.
Use an absent output directory on an executable filesystem.

```sh
python3 -I -S -B tools/rebuild_disk_init_short_views.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$OUT/short"
python3 -I -S -B tools/rebuild_disk_init_short_views.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$OUT/short" --verify-only
python3 -I -S -B tests/test_disk_init_short_views.py \
  --compiler "$OUT/short/compiler-rebuilt-2" --core-compiler "$CORE" \
  --edge-compiler "$EDGE"
```

The optional test argument `--edge-compiler` runs all four configurations.
The base test uses the ordinary 25-object archive group. Supply the verified
edge compiler to exercise the two-owner, six-owner/scalar and fourteen-object
descriptor groups as well. The native short compiler rebuilds each legacy
object first, then compiles the short program twice with an empty PATH.

## Compiler and proof

`tools/hia_short_views_overlay.py` authors a self-hosted HIA compiler from the
pinned edge compiler sources. It uses the existing `emit_bytes` operation
for consecutive literal emissions to stay within the 10,000-operation
compiler budget. Compiler input modes continue to emit the original forms.
Only the new payload headers select the shorter forms.

| Source mode | Short mode |
| --- | --- |
| link-views | shortview |
| subviews | shortsub |
| disjoint | shortdis |
| edge | shortedge |

The compiler uses signed disp8 for eligible MOV and LEA addresses. Writing
EAX zero-extends a 32-bit constant. MOV with a sign-extended immediate
handles values from −2³¹ to −1. All wider values keep the original 64-bit
form. These transformations preserve flags and instruction count.

The checker decodes every original and new instruction and translates
branch targets, symbol offsets and external call sites by instruction
index. It checks the exact accepted equivalent for each instruction.
It requires byte-identical ABI sections and verifies the complete
relocated text against both kernel images. A separate sealed HIA prelink
run admits 25 objects, 56 interface records and 36 external relocations.
The lock includes each original and candidate object digest, source digests,
instruction counts, native gate objects, workspace, output and input bundle.

## Measured object groups

| Predecessor edge objects | Original .text | Short .text | Savings with 16-byte alignment |
| ---: | ---: | ---: | ---: |
| 0 | 912021 | 834068 | 78000 |
| 2 | 857771 | 779818 | 78000 |
| 6 | 811781 | 733828 | 78000 |
| 14 | 779077 | 701124 | 77952 |

Each row saves 77,953 bytes of instructions. In the base group, 140,864
instructions include 17,961 shortened addresses, 4,649 zero extensions,
275 sign extensions and 7,196 verified internal branches. The host campaign
checks 4,336 directed and 282 persistent operations per row, with a separate
81 guarded calls per row. It also runs native HIA constants on both sides
of the zero-extension and sign-extension thresholds and corrupts six fields
in disposable objects to check refusal.

## Disk-init integration

Add `--short-views-compiler "$OUT/short/compiler-rebuilt-2"` to the selected
candidate build. Keep the same `--core-compiler` and any existing edge
selection. The original objects remain in `native/` or `edge-*.o` as
predecessors. The new admitted group is in `short-views/`. Use the same
guest, replay and rejection control commands as the parent build.

The 120-object native-constructor and loader-claim candidate kept the boot
peak at 13,376 bytes, the fault peak at 3,984 bytes, and both syscall and
callback peaks at 56,912 bytes. Q35 can refill its translation budget on
the dynamic parser entry or the resumed callback path. This configuration
uses a fixed icount shift of five on both boards for those two cases and
keeps the existing raw-count, register and strict replay assertions.
