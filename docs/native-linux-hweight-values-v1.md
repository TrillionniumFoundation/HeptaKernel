# Copied generic hamming-weight values

Four isolated HIA scalar functions count set bits in the low 8,16,32,64
bits of explicit copied unsigned values. No bitmap, pointer, hardware
instruction, system state or production path is read or changed.

The byte-exact original Linux source at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` includes
`lib/hweight.c` software arithmetic, the exact original constant
macros and generic arch wrapper. Four controlled C source profiles
(BITS_PER_LONG=32/64, CONFIG_ARCH_HAS_FAST_MULTIPLIER present/absent)
run the original software and public wrappers and constant expressions.
The 32 branch is a controlled original preprocessor arithmetic branch
on the LP64 host, not a real 32-bit target qualification. Narrow
arguments are compared as original unsigned-int software inputs with
high-bit truncation controls; the HIA uses an explicit narrow mask
and unsigned pair/group addition.

104,340 actual native scalar calls and independent integer bit-count
models agree. Exhaustive low 8 and 16 value domains, plus full high-bit
controls; 32 and 64 each 16,137 bounded cases. Each of four original
C UBSan profiles executes 104,340 calls each of software, constant,
and generic public paths: 1,252,080 actual original calls.
Eight compiled semantic mutants detected; two malformed graph controls
refuse without writing output. Actual typed gate24 one object/four
records/zero relocations, exact loaded native text checked. Raw stack
1,032/1,080/1,128/1,176, conservative 7,216/7,360/7,504/7,648, all
<=16,384 unchanged gate. Actual protected 16 KiB host thread replayed
all 104,340 calls with 4 KiB verified caller reserve and two guard
faults. Full Linux and production acceptance remain HOLD.

```sh
python3 -B tests/linux_hweight_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-hweight-values-v1.json`.
