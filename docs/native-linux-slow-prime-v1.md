# Linux standalone slow prime numerical helpers

The original Linux v7.3.4 lib/math/prime_numbers.c and existing locked int_sqrt.c are content/blob pinned to 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Only the standalone pure slow_is_prime_number and slow_next_prime_number original definitions are translated and executed. The full original source is retained as provenance; no public is_prime_number/next_prime_number cache, RCU, mutex, bitmap, or allocation paths are compiled or exercised. No cryptographic operations are present.

The slow predicate computes floor sqrt via a real typed import of the existing unmodified mainline src/linux_int_sqrt_v1.hepta provider (pinned base commit/blob/source/compiler-object SHA in lock). Descending trial division preserves the original helper's exact return condition. The original helper treats 1 as true, unlike mathematical primality, and the original slow next helper therefore returns 1 from input 0. At ULONG_MAX the next helper returns the sentinel, and the candidate explicitly preserves these results. The behavior is not a changed public primality predicate.

The candidate uses original full unsigned LP64 input width. Its slow descending trial division and iterative next search inherit original worst-case runtime; this test deliberately does not claim full-width worst-case latency or public optimized path equivalence. Selected full-width cases are known composites with a factor equal to floor sqrt or exact sentinel boundaries, while exhaustive small values and bounded random cases cover ordinary behavior. The buffer adapter checks selector and size, before any write, and returns the result as little-endian u64.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_slow_prime_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test extracts exactly the two original numerical definitions, compiles with the complete locked original sqrt.c and minimal type/bitops/export shims, compares GCC O0/O2/O2+UBSan to an independent ascending mathematical predicate (explicit exceptions for the original helper's 1/sentinel), and confirms the existing native sqrt dependency against Python isqrt on predicate cases. Real external ELF relocations bind the sqrt provider and both new helpers. Two cold build objects and both link orders agree. Missing sqrt, wrong typed import and independently compiled wrong same-symbol sqrt provider are detected, plus three new helper semantic mutations and 195 no-write malformed buffer calls.

Observed predicate comparisons: 67,549 (all 16-bit inputs plus random bounded and 13 known high-width composites), next comparisons: 8,694 (small exhaustive, bounded random, and two sentinel boundaries). Ordinary x86-64 userspace numerical scope only, not live kernel call-site adoption, public cache migration or boot acceptance.
