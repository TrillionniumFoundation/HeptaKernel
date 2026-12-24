# Linux math.h and UAPI unsigned alignment/rounding values

Original Linux v7.3.4 math.h, include/uapi/linux/const.h and LP64 generic div64.h are content/blob locked to 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. This candidate covers twelve unsigned numerical instantiations of original raw alignment, arbitrary-multiple rounding, unsigned division rounding, and ULL division expressions. Two actual canonical unsigned divide providers are imported and source/blob/compiler object pins remain unchanged.

The documented alignment domain for round_up, round_down, DIV_ROUND_UP_POW2 and __ALIGN_KERNEL is a nonzero power of two (or its mask). For raw unsigned arithmetic outside that domain the C expression may still be defined, so the adapter preserves the exact raw C result and sets an explicit domain-outside flag. Raw round_up/down and ALIGN are defined even at zero alignment, but DIV_ROUND_UP_POW2 divides and rejects zero. At x=6,d=3, original DIV_ROUND_UP_POW2 returns 3 rather than mathematical ceil 2, and the flag is 1. In-domain unsigned additions can wrap, e.g. round_up(UINT64_MAX,2) returns 0 versus the mathematical 2^64. The test separately measures domain-outside and in-domain mathematical discrepancy rows; it never silently replaces the original unsigned operations.

Other original unsigned rounded division expressions retain wrapping addition; raw rounddown uses n-floor(n/d)*d subtraction identity. ULL modes retain nonzero u32 divisor contracts, other divisions use full u64. Unknown selectors, malformed sizes, zero division and too-wide u32 divisor are refused before writing output.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_math_align_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

Exact original macro bodies and original UAPI const header and do_div macro are compiled GCC O0/O2/UBSan for the pinned unsigned argument types; 440,663 rows (twelve modes) match independent raw integer model and real native HIA values across three linked replicas. Actual power2-domain flags are independently checked; in-domain mathematical discrepancy and raw outside-domain counts are retained in the receipt. Eight isolated original zero-divisor UBSan process controls, 225 no-write adapter refusals, four true typed PLT32 relocations, two identical cold object sets, forward/reverse link, typed mismatch/missing provider and five compiled semantic mutations are measured.

This is ordinary unsigned LP64 userspace numeric evidence, not every mixed C type instantiation or a production kernel alignment adoption.
