# Copied scalar fns: true original 32-bit absent semantics

The original fns(unsigned long,unsigned int) returns the bit
index of the nth set bit in an ordinary copied scalar word,
or BITS_PER_LONG when absent. Original ILP32 therefore returns
32 rather than the previously qualified LP64 64 sentinel.
This independent narrow wrapper preserves original unsigned
32-bit word narrowing, the original unsigned-int count
narrowing in the reused provider, and the absent remap.
It does not repeat the existing selection algorithm.

The exact prior fns64/parity object and canonical bit-scan object
are independently compiled and checked by source and machine
digest; actual three-object typed graph has ten records and
two relocations. Original bitops.h fns and generic __ffs
source excerpts are byte-locked. True freestanding original
ELF32 Intel 80386 O0 and O2 executables with ILP32 static
assertions run through pinned QEMU i386 userspace: each checks
8,034 copied inputs, both exit 0, wrong answer control exits 1.

8,034 actual x86-64 HIA wrapper calls and 8,034 actual linked
fns64 comparison calls agree with an independent set-bit
enumeration model, including 5,524 observed absent-64->32
remaps and 2,402 inputs with high bits in the original
unsigned-int count. Five actual compiled semantic mutants
detected including wrong same-ABI fns and FFS providers;
three malformed typed graphs rejected with unchanged output.
Exact loaded linked text checked. Transitive raw 3,192 ->
conservative 13,696 <=16,384; actual protected 16 KiB host
thread replays every wrapper case with 4 KiB caller reserve
and two guard faults.

Only abstract copied natural-number bit selection, not actual
bitmap access, bit storage, page, address, device, resource
or kernel state. No native i386 HIA or whole Linux/kernel
call-chain/production acceptance claimed.

```sh
python3 -B tests/linux_fns32_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --qemu-i386 /path/to/pinned/qemu-i386 \
 --output /absolute/new/output-directory
```
