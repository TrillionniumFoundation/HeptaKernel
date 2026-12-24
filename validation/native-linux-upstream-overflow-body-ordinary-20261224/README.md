# Actual stock arithmetic and shift overflow test bodies, ordinary fixture

Original public Linux lib/tests/overflow_kunit.c blob
19cb03b25dc57a6fcb452c2ec491560c491c8e7a at exact original commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Only the unchanged
original arithmetic/shift region from SKIP definition through
#undef TEST_ONE_SHIFT is compiled and executed. This excludes
the original allocation, pointer/range, size/device, type-set and
structure tests. No actual kernel state, KUnit framework, allocation
test, physical hardware, or production caller is accessed.

Actual original test bodies include homogeneous 8/16/32/64-bit signed/
unsigned arithmetic, four mixed destination type arrays, all four
original shift suites and original local macro side-effect checks.
Original overflow.h pure check/wrapping macros exact extracted source
SHA256 2d74e0f03eb27dabebf278943238a627dac7e61952a57f88625c99341f6df594;
selected exact body SHA256
e15c6196c63dd3cd95d9530e28ee1b62fec66ede9926463a0b745b2f665e9a66.
The ordinary C tracing shims change macro definition labels only
for calling the original macros with single-evaluated operands;
actual HIA branch maps those explicit canonical numeric types/values
to native_linux_mixed_integer_overflow_values_v1, checks input and
output canaries, and stores the exact numeric result in private
caller variables. C expression sequencing is verified in the caller,
not a claim of native production C macro replacement.

Each actual suite run: 16 groups, 154 arithmetic table rows,
113 original shift rows, 7238 original assertions and 4117 numeric
operation traces. Note the stock shift macro only asserts on failure;
all 113 numeric shifts additionally have actual result and overflow
trace comparison. Three original host profiles GCC O0/O2/UBSan with
original kernel signed-wrap semantics (-fno-strict-overflow) and both
actual preferred-v23 host native link orders: all 161464 trace bytes
identical (type codes, input bits, output bits, overflow flag), SHA256
fd38c58e291a615df9fefe5ffc1996bbb0aa462b2c2a2b5412ce77bfea5419be.
Each native profile has 4117 actual direct bridge calls, 8234 total,
every original assertion passes. Two true i386 original C profiles
O0/O2 execute the same original selected body and must match internal
group/table/shift/trace/assertion counts; i386 numerical digest is not
claimed equal to LP64 because input long widths can differ. Total
7 actual positive original/native profile runs, 50666 assertions.
Separate wrong expected first arithmetic row causes exactly four
original assertions to fail in both original host and actual native
(no raw result trace change), and true i386 bad run exits1.

Strict C UBSan without the original kernel signed-wrap compilation
profile actually reports signed int 2147483647+1 overflow, exit1.
This unsupported strict profile is preserved separately, not silently
reclassified as defined. Positive original UBSan-wrap passes.

Reproduce with exact original public file, the independently source-
only-cold preferred v23 pack, and previously qualified QEMU/i386
libgcc identities:
```
python validation/native-linux-upstream-overflow-body-ordinary-20261224/run.py \
  --upstream /path/to/original/overflow_kunit.c --pack /path/to/v23-cold-pack \
  --qemu /path/to/exact-qemu-i386 --libgcc32 /path/to/exact-i386-libgcc.a
```
Initial local fixture preprocessor width expression was refused
(sizeof in #if); corrected to actual compiler-provided __SIZEOF_LONG__.
Additional raw trace JSON output field initially omitted, corrected
test harness formatting only. All actual final profiled test body
bytes and original C math macros unchanged.
