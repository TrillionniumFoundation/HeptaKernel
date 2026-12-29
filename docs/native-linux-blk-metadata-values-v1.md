# Linux block metadata length conversion — pure arithmetic

Pinned `bio_integrity_intervals` and `bio_integrity_bytes` from
`include/linux/blk-integrity.h` calculate numeric metadata lengths.
This ordinary native HIA candidate qualifies only these conversions;
it does not modify integrity generation/checking, protection state,
metadata, device configuration, real I/O, or any kernel path.

The 32-byte input consists of four LE u64 fields: sector count, interval
exponent, metadata length per interval, and a comparison-profile selector
(0 = original disabled-compile stub, 1 = original enabled-compile
arithmetic). This selector is a host testing ABI and does not change a
real kernel configuration. Sector count must fit u32, exponent and
metadata length u8, and selector 0 or 1. Enabled arithmetic requires
exponent 9..40 so the u32 source shift is defined; disabled arithmetic
always returns zero and does not evaluate that shift. The 16-byte output
contains two LE u64 values (interval count and byte count with original
u32 product wrap). Invalid shape/domain returns -EINVAL as u64 with no
output write; buffers must be valid and separated.

The complete pinned source headers are hashed. Both original enabled
and disabled function definitions are extracted exactly and compiled at
GCC O0/O2 with minimal host fixture fields. The independent Python
reference uses integer division and product masking. The ordinary native
HIA output must match the appropriate original compile profile.
Replay:

```sh
python tests/test_linux_blk_metadata_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The source directory must contain the two pinned header basenames.
No real protection state, request, data or integrity policy is touched.
