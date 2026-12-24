# Copied EWMA arithmetic: true original ILP32 domain

The original DECLARE_EWMA unsigned-long arithmetic is explicitly
different on ILP32. These three isolated ordinary copied-value
entries qualify precision 0..30 and log2(weight reciprocal) 0..31,
narrow copied internal/value words to the original unsigned-long
width, and preserve the original reduction modulo 2^32 **before**
the final right shift. This is not an inference from truncating
the previously qualified LP64 result. Illegal profiles return the
explicit refusal sentinel; validity returns zero.

The original source macro and compile-time log helper excerpts
are byte-locked. Actual original 31*32=992 compile-time profiles
instantiate the unchanged macro on private local scalar fixtures.
READ_ONCE/WRITE_ONCE in that fixture are ordinary private scalar
accesses, not any concurrency or real-state claim. No actual
statistics, CPU state, configuration, kernel structure, device,
memory ownership or live EWMA is read or changed.

Original freestanding ELF32 Intel 80386 O0 and O2 executables
with static ILP32 assertions run through pinned QEMU i386
userspace. Each checks 18,272 original add/read rows; both
exit 0, the wrong expected-value control exits 1. Two actual
bad original compile profiles (precision 31 and weight 3)
refused. The independent mathematical model uses arbitrary
precision with modular reduction before division. 28,176
real x86-64 HIA calls include all 992 valid profiles and 768
invalid adapter calls. The fixed prior LP64 object, independently
regenerated and linked, executes 9,136 same narrow-input add
calls: 5,814 of its truncated outputs differ from the actual
ILP32 result. This is an observed architecture-width arithmetic
difference, not a deployment comparison.

Eight actual compiled semantic mutants detected and two malformed
typed graphs refused unchanged. New candidate and old baseline
each one object/three records/zero relocations. Exact loaded
text checked. New conservative stack 7,648/6,976/6,736
<=16,384; actual protected 16 KiB host thread replays every
case and verifies 4 KiB caller reserve and two guard faults.
The initial two original-fixture builds failed due absent
freestanding __always_inline and __u32 declarations, required
for the true 32-bit header branch. Only those fixture declarations
were supplied; final complete run passed. No claim of native
i386 HIA, actual kernel call-chain, whole Linux or production.

```sh
python3 -B tests/linux_ewma_ilp32_copied_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --qemu-i386 /path/to/pinned/qemu-i386 \
 --output /absolute/new/output-directory
```
