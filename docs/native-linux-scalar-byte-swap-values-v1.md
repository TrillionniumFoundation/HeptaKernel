# Copied scalar byte and halfword permutations

Five isolated copied integer entries implement original swab16,
swab32, swab64, swahw32 and swahb32 numerical permutations. Original
unsigned input-width narrowing is preserved. No pointer, actual
buffer, network, device, configuration, address or system state is
read or modified. No production path changes.

Pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/uapi/linux/swab.h` original scalar constant macro,
generic fallback helpers and public macros are locked. Three
controlled original C UBSan profiles cover generic fallback,
compiler-builtin swab16/32/64 public paths, and original 64-through-32
fallback composition. These are numeric compiler branches, not
physical 32-bit or actual architecture deployment claims.
HIA staged unsigned mask permutations are compared with independent
byte-sequence permutation, not a memory-access implementation.

109,211 actual HIA calls match the independent model, including
all 65,536 low16 values with high-bit controls and 10,135 each for
the other four permutations. Three original profiles and three
original scalar paths (constant/fallback/public) each execute
109,211 calls = 982,899 actual original C UBSan calls. Eight
actual semantic compiled mutants detected and two malformed
typed graphs refused without output writes. Actual gate24 one
object/five records/zero relocations; loaded text byte-identical.
Raw 872/1,000/1,128/872/872, conservative
6,736/7,120/7,504/6,736/6,736 all <=16,384. Actual protected 16 KiB
host pthread replayed all 109,211 calls, verified 4 KiB caller
reserve and two guard faults. Full Linux/production deployment HOLD.

```sh
python3 -B tests/linux_scalar_byte_swap_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
