# Copied scalar integer representation conversions

Three isolated scalar entries implement numerical 16, 32 and 64-bit
conversion between explicitly copied representation profiles (0 little,
1 big) and target representation (0 little, 1 big). These are abstract
numeric flags, not actual CPU architecture or configuration queries.
No pointer, memory address, actual buffer, networking, device, state
or production path is accessed or changed. Original pointer or network
conversion helpers are not implemented.

Mode 0 returns profile/domain validity; mode 1 returns the numeric
result, including original width narrowing. Invalid profile/target
or mode returns zero, which can also be a valid numeric result; use
the explicit validity mode. Numeric conversion is symmetric in the
original cpu-to and inverse paths, so a single value mode serves both.
The same-profile result is original width-limited identity; opposite
profile calls the exact already qualified scalar swab provider.
All three original width exports from the fixed provider at
`08cbf6f28a9823bc095a7deb927c8a53137a284f` are reused through
typed imports; the full five-export source/object rebuilds twice
with the independently qualified hash. Actual gate24 two objects,
11 records and three relocations.

Exact integer-only constant and public macros from the pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
uapi little- and big-endian headers and original scalar swab source
are compiled as two controlled C numeric profiles, not a claim of
physical big-endian target execution. Both conversion directions
and both original public/constant paths are compared.

168,950 actual HIA calls match independent byte permutation/identity
model (including six invalid-mode controls), 337,552 original C
UBSan calls, 84 invalid-profile/target rows, and all 65,536 low16
values in one opposite-profile path plus bounded high-bit/random
rows across all width/profile combinations. Seven actual compiled
semantic mutations including accepted same-ABI erroneous swab
provider detected; three malformed graphs refused without writing
output. Actual linked/loaded machine text matched. Raw 2,056/2,184/
2,312; conservative 10,288/10,672/11,056 <=16,384 all three. Actual
protected 16 KiB host thread replayed all 168,950 calls, verified
4 KiB caller reserve and two guard faults. Full Linux and real
kernel deployment remain HOLD.

```sh
python3 -B tests/linux_scalar_byteorder_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
