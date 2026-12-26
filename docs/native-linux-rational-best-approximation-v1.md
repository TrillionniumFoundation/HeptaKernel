# Linux rational_best_approximation: ordinary native HIA candidate

The full original GPL-2.0 lib/math/rational.c and declaration header are retained at the pinned Linux v7.3.4 commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The candidate preserves original LP64 unsigned continued-fraction and semiconvergent selection; checked division is reached only with nonzero denominators. The Euclidean remainder is calculated as n - (n/d)*d, where the product never exceeds n. Tie comparisons and addition/subtraction/multiplication have exact u64 wrap semantics.

The candidate intentionally preserves two original behaviors that differ from unconstrained mathematical optimality, established against the original compiled C in three independent GCC modes:

* A zero maximum numerator can still produce a positive numerator: (given 1/2, max numerator 0, max denominator 2) yields 1/2. 1,066 such cases occurred in the small exhaustive grid.
* For given (1, 2^64-1), maxima (1, 2^63), 2*t wraps to zero and original C returns 0/1, although 1/2^63 is an admissible strictly closer value. This is a reproducible original-width behavior, not a blanket correctness claim.

Zero given denominator returns 1/0. Zero maximum denominator cannot describe a finite admissible fraction. The adapter preserves original results on these inputs. It rejects only malformed encoded lengths, before writing anything. The original kernel pointer semantics are outside this ordinary caller-provided buffer test.

Reproduce with compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_rational_best_approximation_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test compares two identical real HIA ELF builds to GCC O0, O2, O2+UBSan and a separate Python unsigned-width convergent model, with small exhaustive bounds, full-width Cartesian edges, seeded random width/cap values, long Fibonacci continued fractions, and explicit original overflow witnesses. Independent bounded mathematical optimization enumerates each small allowed denominator and its nearest feasible numerator, separately reports 1,066 zero-cap original divergences, and confirms all remaining 28,854 small cases. Four compiled mutations change tie strictness, doubled threshold, numerator semiconvergent and limiting coefficient selection. Input and output canaries are checked.

Scope: ordinary x86-64 userspace candidate. No production Linux call-site adoption, full Linux boot, or mathematical behavior changes.
