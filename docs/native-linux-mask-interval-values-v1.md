# Copied ordinary numerical mask intervals

An isolated scalar entry computes the numerical interval of set bits
from an explicit width (8, 16, 32 or 64) and high/low endpoints.
It returns zero for any non-domain input; a legal interval always
has a nonzero result. The original fixed-width GENMASK macros and
single-bit BIT macros are extracted exactly from pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/linux/bits.h`, including their original compile-time
check and type-max macro dependencies. This is only abstract integer
arithmetic: no real bitmap, actual bitfield/register or pointer,
live kernel, device, network, configuration or permission operation.

15,612 actual HIA calls: all 2,780 legal intervals over the four
widths and 12,832 explicit adapter refusals. The independent model
sums individual powers of two. Original C UBSan executes 7,060
actual valid-domain calls (2,780 fixed-width GENMASK, 120 fixed-width
BIT at single-element intervals, 4,160 GENMASK long/ULL on LP64).
The original arithmetic is exercised with dynamic endpoints only
inside the valid domain. Separate literal compile controls use
original compile-time checks: five bad literals rejected, three
valid boundary literals accepted. This does not imply a physical
32-bit profile or a runtime original rejection contract for invalid
inputs. Six compiled semantic mutations detected; two malformed
typed graphs refused with untouched output. Actual one-object typed
gate has one record and zero relocations. Linked machine text matches
the admitted machine text.

Raw stack 1,160 -> conservative 7,600 <=16,384; actual protected
16 KiB host thread runs every case with 4 KiB caller reserve and
two guard faults. Full Linux and production remain HOLD.
An initial original-fixture smoke compile failed because two exact
multiline excerpts omitted their original final newline; the pinned
original newline was restored and the full final test rerun.

```sh
python3 -B tests/linux_mask_interval_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --output /absolute/new/output-directory
```
