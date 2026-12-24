# Copied word-part values: actual original ILP32 comparison

The previous copied wordpart implementation was explicitly qualified
against original LP64 C. This independent numeric profile binds the
exact prior source and machine object and adds one narrow/wide
REPEAT_BYTE route for the original ILP32 type semantics.

For a 32-bit unsigned-long input the original factor is 0x01010101
and arithmetic returns modulo 2^32. For a 64-bit unsigned input the
same 32-bit unsigned-long factor participates in 64-bit unsigned
arithmetic, not the LP64 factor 0x0101010101010101. REPEAT_BYTE_U32
truncation and ordinary high/low word extraction reuse the previously
qualified scalar provider. No aligned_byte_mask, actual memory,
address, device, RTC, configuration or live kernel operation is
implemented. This is x86-64 HIA machine code with an explicit abstract
ILP32 input profile, not an i386 HIA backend claim.

A real freestanding original C executable with static ILP32 size
assertions, identified ELF32 Intel 80386, runs through the pinned
QEMU i386 userspace binary in both O0 and O2 builds. Each checks
8,304 exact arithmetic rows against the independent mathematical
model, including 32-bit unsigned-long and 64-bit unsigned input
forms across all six original wordpart operations. Wrong expected
value control exits 1 versus each actual valid executable exit 0.
The fixture uses an ordinary process exit only; does not execute
or modify any kernel implementation. 8,316 actual x86-64 HIA
calls match the same oracle rows and 12 explicit unknown-profile
refusals; 658 wide-repeat rows differ from the LP64-factor result.

Actual typed graph two objects, eight records, one relocation;
fixed prior machine object independently regenerated and checked.
Four compiled semantic mutations detected (including wrong same-ABI
low32 provider), three malformed graphs refused with untouched output.
Actual loaded text checked. New entry raw stack 1,720 -> conservative
9,280 <=16,384; five reused scalar entry bounds also remain below
16,384. Actual protected 16 KiB host thread replayed every case,
verified 4 KiB caller reserve and two guard faults.
Full Linux, real kernel call-chain and production remain HOLD.

```sh
python3 -B tests/linux_wordpart_ilp32_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --qemu-i386 /path/to/pinned/qemu-i386 \
 --output /absolute/new/output-directory
```
