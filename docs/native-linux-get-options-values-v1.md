# Ordinary captured integer-list/range values

This candidate qualifies the exact generic Linux get_options/get_range
text-to-integer-list behavior in bounded ordinary memory. It only
returns a numeric array and explicit consumed byte offset. It
does not execute or apply the parsed values to any real boot argument,
module option, device, configuration or permission.

The external interface passes one captured read view with eight-byte
little-endian raw nints followed by the captured text, a disjoint
mutable integer-array byte view, and explicit eight-byte scratch
view. nints is interpreted as its original signed32 value. Positive
nints is bounded to 16384 for this candidate, and the array must
contain at least max(nints,1) four-byte slots. nints=0 validates
and counts with the original first-slot temporary behavior; negative
or one-slot nints retains the original no-parse count. A needed
capture must be NUL-terminated within 4096 ordinary bytes. Only
reachable original character values are parsed.

The actual previously qualified native get_option and shared
permissive simple_number_value providers are imported with exact
source/object locks, along with native strlen. The original
int32 lower/upper value wrapping, signed range difference
saturation, exclusive upper endpoint while filling a range,
capacity partial writes, cursor precisely at the upper-range
start, decreasing range stop and INT_MAX count guard are retained.
All output bytes and explicit scratch state are compared, including
the original overwritten temporary slot in validation mode.

Exact original Linux get_options/get_range/get_option and the
original permissive source and subtraction-overflow macro compile
-O0/O2 signed/unsigned char. A separate model comparing array values,
counts and offsets with guard pages/canaries passes 11,165 valid
rows and 33,495 original C comparisons, including 2,175 validate
mode rows. Six malformed ordinary adapter controls refuse unchanged.
The independently compiled range-step mutant incorrectly fills
1,5,3 for original 1,2,3 and is detected; every other five module
object bytes are unchanged.

The actual six-module 15-export ordinary graph has nine typed PLT32
relocations, all resolved; the final repeatable binary has zero
relocations, unresolved imports or dependencies. Missing imported
provider links fail.

Replay:
```sh
python3 -B tests/linux_get_options_values_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

This is captured value parsing only; production dispatch and full
Linux acceptance remain HOLD.
