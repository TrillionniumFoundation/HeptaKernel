# Linux polynomial_calc: bounded ordinary native HIA candidate

The original GPL-2.0-only lib/math/polynomial.c and descriptor header, plus full math.h defining mult_frac, are retained verbatim and blob/content locked to Linux v7.3.4 commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Original signed division truncates toward zero; redistribution computes quotient product and remainder product independently before addition.

The HIA buffer transport supports 1..64 terms of degree at most 64, requiring exactly the final degree-zero sentinel. These are explicit candidate transport caps (not an original Linux API degree/count limit). All shape checks precede evaluation. The input can encode any signed LP64 data, coefficient, distributed/leftover divider and total divider, subject to original C-defined arithmetic. A zero total divider defaults to 1; a degree-zero term ignores its distributed divider, even if zero. Each signed division guards zero denominator and LONG_MIN/-1. Multiplication is guarded by a wrapped product followed by a safe exact division check; if an overflow changes the mathematical product by a nonzero multiple of 2^64, division by any nonzero signed-64 factor cannot return the original multiplicand because its truncation interval has width at most 2^63. Signed addition checks result ordering by addend sign. Any undefined arithmetic returns ERANGE without writing output. Shape failures return EINVAL without writing output. These refusal statuses are adapter semantics, not claims that original C itself returns these errors.

Factor redistribution is not exact rational polynomial evaluation. For data=3, degree=2 coefficient=1 distributed divisor=2 leftover=1, and a zero terminal term, original C returns 1 (two rounded operations); computing the exact rational expression and truncating only at the end gives 2. The HIA reproduces the former rather than replacing the algorithm.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_polynomial_calc_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test compiles the complete original polynomial.c with the exact mult_frac macro from locked math.h and minimal export/module shims. It compares HIA machine code and independently checked Python signed arithmetic with GCC -O0, -O2 and -O2 UBSan for C-defined inputs, runs ten separate UBSan processes for original undefined-arithmetic controls, checks 5,689 arithmetic refusals on two cold HIA builds, shape failures, immutable input/output canaries, and four compiled HIA mutations. It includes exhaustive small values, mixed terms and signs, full-width edges, and degree/count cap boundaries.

Scope: ordinary x86-64 userspace values only. No production Linux call-site adoption, complete descriptor-domain migration, or kernel boot validation.
