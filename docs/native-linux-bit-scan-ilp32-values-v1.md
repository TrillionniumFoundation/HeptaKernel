# Canonical bit scan: true original i386 branches

The exact existing five-export canonical bit-scan object used
elsewhere in this line and in shared mathematical consumers
is independently regenerated and checked. No new HIA symbol
or duplicate old implementation is introduced.

Original generic Linux headers are revalidated from their
locked revision. This experiment compiles the actual
BITS_PER_LONG==32 generic fls64 high/low split and the original
include/linux/bitops.h __ffs64 32-bit lower/high-half branch.
The nonzero 64-bit last-set index is compared against original
fls64 minus one (explicit composition; not a claim of an
original i386 __fls64 function). Generic 32-bit fls/ffs results
are also checked against original nonzero __fls/__ffs plus one.
Zero cases in the original undefined 64-bit nonzero domain
are never executed, and the existing native checked refusal
is preserved.

Actual original ELF32 Intel 80386 C O0/O2 freestanding
executables with static ILP32 assertions run in the pinned
QEMU i386 userspace binary. Both check 10,293 original rows
and 3,868 additional original 32-bit nonzero checks, 14,161
original checks per successful executable; both exit 0,
wrong expected-value control exits 1. 10,295 actual
x86-64 HIA canonical calls match the independent word model
and the same original-defined rows including the two native
zero refusals. Two compiled semantic mutants detected,
two malformed typed graphs rejected with unchanged output.
Exact prior 8,680-byte object identity, real gate24 one
object/five records/zero relocations, and loaded text checked.

Five conservative stack bounds 7,792/7,792/7,936/7,792/7,936
<=16,384; actual protected 16 KiB host thread replays every
call with 4 KiB reserve and two guard faults. Initial
freestanding compile rejected redundant __ffs macro declaration;
the original locked header's own aliases are used unchanged
in final complete run. This is actual original i386 arithmetic
evidence, not native i386 HIA, an actual bitmap or memory
operation, real kernel call-chain, whole Linux acceptance
or production deployment.

```sh
python3 -B tests/linux_bit_scan_ilp32_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --qemu-i386 /path/to/pinned/qemu-i386 \
 --output /absolute/new/output-directory
```
