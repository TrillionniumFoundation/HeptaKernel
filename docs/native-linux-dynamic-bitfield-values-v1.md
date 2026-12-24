# Copied dynamic bitfield scalar values

Two functions return only the original numeric dynamic prepare/extract
value from a copied unsigned 64-bit mask and ordinary copied word.
No actual register, MMIO, I/O, pointer, device, address, configuration,
permission or state is read or changed. No field-modify or memory
operation is implemented and no production path changes.

Byte-exact original `__field_prep` and `__field_get` dynamic C23 macros
from Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/linux/bitfield.h` are compiled with exact LP64 generic
`__ffs64` and generic ffs source, plus BITS_PER_TYPE macro.
This is the runtime-mask u64 arithmetic only, not the constant-mask
compile-time validation path. The original dynamic macro directly
uses the least set bit of a nonzero mask; a discontiguous mask is
evaluated by the same numerical dynamic formula, not misrepresented
as passing a separate compile-time contiguous-mask check. Zero mask
is outside the original documented nonzero contract and is refused
without invoking the original undefined-on-zero ffs helper. It is not
claimed that every compiled zero-mask path actually traps.

Mode 0 returns domain validity, mode 1 the processed value; zero
invalid or unsupported mode returns zero but the separate validity
must be consulted because zero is also a valid output. The candidate
reuses this line's fixed bit-scan provider, exact source blob and
rebuilt object SHA verified. The actual typed gate24 accepts two
objects, eight records, two relocations.

114,384 actual HIA scalar calls agree with independent lowbit/product
or quotient math. Actual original GCC C23 O0/O2 UBSan: 114,360 calls.
16,082 distinct nonzero masks include all 2,080 contiguous 64-bit
interval masks; 28,020 valid discontiguous rows. Ten zero-mask
contract refusal rows and four invalid-mode controls. Seven actual
compiled semantic mutations (including accepted wrong same-ABI ffs
provider) detected, three malformed graph controls refused without
output writes. Exact actual loaded text checked. Both native raw
2,328 and conservative 11,104 <=16,384, full real protected 16 KiB
host pthread replay with 4 KiB caller reserve and two guard faults.
No actual kernel deployment or full Linux acceptance.

```sh
python3 -B tests/linux_dynamic_bitfield_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-dynamic-bitfield-values-v1.json`.
