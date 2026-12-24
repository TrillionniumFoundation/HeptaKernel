# Copied scalar count order values

Two independent ordinary integer wrappers preserve the exact
original get_count_order(unsigned int) and
get_count_order_long(unsigned long) arithmetic. This returns
the least power-of-two exponent covering a positive copied
count, and the original signed -1 result for zero, encoded in
the u64 result word. It does not reuse general order_base_2's
different zero result. The 32-bit entry preserves original
unsigned-int narrowing; the 64-bit entry is the LP64 unsigned
long domain. True ILP32 original unsigned-long behavior is
also checked against the same narrow numerical entry.

These wrappers reuse the exact previously qualified canonical
FLS32/FLS64 object, not an independent rounding algorithm.
The locked original generic headers and isolated original
fls_long/get_count_order/get_count_order_long definitions
are independently rechecked. This is purely an abstract
integer exponent: no actual page, allocation, permission,
device, address, resource decision or live kernel operation.

12,828 actual HIA calls match the independent mathematical
least-covering-power model and 12,828 original LP64 C UBSan
calls, including 37 original zero/narrowed-zero signed -1
rows. Real freestanding ELF32 Intel 80386 O0 and O2 original
executables with static ILP32 size assertions run in pinned
QEMU i386 userspace: each checks 6,542 narrow count rows
through both original unsigned-int and unsigned-long functions,
13,084 original checks per successful build. Both exit 0,
wrong expected value control exits 1.

Actual typed graph two objects, nine records, two relocations;
fixed provider exact source and machine object regenerated.
Four actual compiled semantic mutations detected, including
wrong same-ABI FLS provider; three malformed graphs refused
with unchanged output. Exact loaded text checked.
Transitive raw stack 2,088/2,056 -> conservative
10,384/10,288 <=16,384; protected 16 KiB thread replays every
row including zero controls, verifies 4 KiB reserve and two
guard faults. No native i386 HIA, actual kernel call-chain,
full Linux or production acceptance claim.

```sh
python3 -B tests/linux_count_order_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --qemu-i386 /path/to/pinned/qemu-i386 \
 --output /absolute/new/output-directory
```
