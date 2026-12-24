# Copied temperature-unit values: original ILP32 signed-long domain

These eleven independent scalar entries qualify the narrower
original signed 32-bit long arithmetic domain, distinct from
the retained LP64 direct and historical unified candidates.
All inputs are ordinary copied signed numeric values represented
as canonical sign-extended 64-bit words. Modes 0/1 return
domain validity or mathematical result; other modes and
out-of-domain operations return zero. The offset argument is
meaningful for the one original offset-taking function only.

Original `units.h` and rounding macros are byte-locked to the
previous original-source receipts. For each fixed operation,
the signed32 valid interval accounts for every original
intermediate multiply, signed offset and round-half adjustment.
For the variable offset operation, both copied operands and
the intermediate product and final difference are checked.
No original signed undefined behavior is represented as a
defined numeric output. The actual fixed signed division
provider is independently compiled and matched to its original
source/object pins. No actual sensor, device, temperature
measurement, control, configuration or live kernel state.

Actual freestanding ELF32 Intel 80386 original C O0/O2
executables with ILP32 static assertions run through the pinned
QEMU i386 userspace binary: 7,684 defined copied arithmetic
rows per valid executable, both exit 0, with wrong expected
value exit 1. Original i386 executions are defined-domain only.
A separately labelled mechanical host int32_t projection of
the original long declarations hits eleven UBSan overflow
controls; these are projection evidence, not i386 UB runs.

23,488 actual x86-64 HIA mode calls:
11,733 rows (7,684 defined and 4,049 explicit domain refusals)
plus 22 invalid modes; all match an independent stage-wise
integer model. Nine compiled mutants detected including a
same-ABI wrong signed division provider; three malformed
typed graphs refused unchanged. Actual two-object typed graph,
18 records and four relocations. Exact linked text verified.
All eleven independent conservative stack bounds pass 16 KiB,
maximum 10,480 bytes. Actual protected 16 KiB host thread
replays every call including invalid modes, verifying 4 KiB
caller reserve and two guard faults. The earlier LP64 unity
dispatcher HOLD and other historical evidence are unchanged.
This cannot claim original i386 HIA code generation, real
kernel call-chain, whole Linux or production acceptance.

```sh
python3 -B tests/linux_temperature_units_ilp32_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --qemu-i386 /path/to/pinned/qemu-i386 \
 --output /absolute/new/output-directory
```
