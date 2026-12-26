# Native copied PELT add-positive and sum lower-bound arithmetic

Ordinary copied scalar value projection of original Linux
`add_positive` and `__update_sa`. It is not an implementation of real
kernel memory writes, lockless access, atomic operations, or scheduler
integration. The exact pinned scalar signed-type macro and arithmetic
macros are compiled on private local C objects; READ_ONCE/WRITE_ONCE in that
oracle are only local ordinary scalar operations.

Input exactly 40 LE bytes: mode=0 wide load/runnable or mode=1 u32 utility
sum; unsigned avg, copied sum, signed-long delta avg bit pattern, signed-long
delta sum bit pattern. Utility sum must fit u32 and delta sum is narrowed to
its signed 32-bit representation exactly as the source macro. Output 32 LE
bytes: new average, sum after copied add-positive, typed lower-bound product
(avg * PELT_MIN_DIVIDER), and maximum of resulting sum and lower bound.
Negative underflow clamps to zero; positive overflow retains original
unsigned wrap. The typed bound wraps at its original width. Domain/shape
refusals preserve output.

Replay:
```sh
python3 tests/test_linux_sched_pelt_sa_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/pelt-sa --fair-original /path/fair --pelt-original /path/pelt
```

The fair folder additionally needs the exact pinned
`include/linux/compiler_types.h` under filename `compiler_types.h`.
19,096 original C O0/O2/UBSan/HIA/model accepted cases, 10,607 floor events,
5,001 domain and 70 shape refusals, five compiled mutants and cold
object byte identity. The wide oracle runs both original load and runnable
field variants. No actual kernel memory or production behavior is asserted.
