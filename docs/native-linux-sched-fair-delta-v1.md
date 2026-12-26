# Native Linux CONFIG_64BIT fair delta arithmetic V1

Exact upstream Linux 7.3.4 `kernel/sched/fair.c` CONFIG_64BIT `__calc_delta` and `calc_delta_fair`, with `NICE_0_LOAD` derived from the locked scheduler fixed-point macros. Full fair.c, sched.h and include/linux/sched.h upstream Git blobs were independently verified for the Dot run. The tested fixtures contain the precise LP64 branch and wrapper, macro definitions and original load_weight structure. A minimal sched_entity wrapper supplies only the original h_load field to the oracle; no other entity state is modeled. The old CONFIG_32BIT cached reciprocal lane is explicitly outside scope.

ABI `native_linux_sched_fair_delta_lp64_v1` accepts 32 input bytes consisting of four LE u64 words: mode, delta_exec, explicit numerator weight, denominator load weight. Mode 0 evaluates the original LP64 helper, unsigned multiplication **wraps modulo 2^64 before division**. Mode 1 requires zero in the explicit numerator/reserved field, and uses the original fair wrapper: denominator NICE_0_LOAD=1048576 returns the unmodified delta; otherwise calculate the wrapped product with NICE_0_LOAD and divide. Zero denominator, unknown mode, mode 1 nonzero reserved word, wrong shape return -EINVAL preserving output (new adapter; the original divide by zero is undefined and is not called). Output exactly 8 bytes LE.

Unsigned long division is implemented by descending shift 63 to 0 and subtracting a scaled divisor only if divisor <= remainder>>shift. The predicate establishes divisor<<shift fits in the current unsigned remainder and cannot overflow. This reproduces Euclidean quotient without widening the original wrapped product or requiring an unchecked native machine division. No performance improvement claimed.

Replay:
```sh
python3 tests/test_linux_sched_fair_delta_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-fair-delta-replay
```
Optional `--original /path/to/three/source/files` verifies full Git hashes and exact excerpts (fair.c, sched.h, include-sched.h). Original C GCC O0/O2 and independent Python unsigned wrapping/division are compared to real ordinary native HIA, including every quotient high-bit position, multiplication wrap, fair bypass, zero denominator and guard refusals. Two cold native objects byte-identical; four compiled negative controls. No live scheduler operation, default scheduling, hardware, runtime integration or production adoption is modified or claimed.
