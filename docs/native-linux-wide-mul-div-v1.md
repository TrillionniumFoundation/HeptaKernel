# Linux mul_u64_add_u64_div_u64: ordinary pure wide numerical provider

The full pinned Linux v7.3.4 lib/math/div64.c and already retained math64.h and x86 div64.h are content/blob locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The original generic function returns U64_MAX when quotient overflows; the original x86 inline arithmetic raises an arithmetic exception on unrepresentable quotient or zero divisor. The candidate intentionally separates generic numeric sentinel and x86-defined value domain.

The HIA implementation creates exact high/low limbs for the unsigned 128-bit product a*b+c. Four 32-bit limb products have exact unsigned64 ranges; the middle carry accumulation is <3*2^32. The addend carry is determined by wrapped-low-word ordering. The complete numerator is <= (2^64-1)^2+(2^64-1)=2^128-2^64. For nonzero d, the quotient fits in u64 exactly when high<d. Where high=0, ordinary unsigned divide suffices. Else the 64-step remainder invariant is r<d: doubling r and adding the next low-word bit produces a value <2*d, so one subtraction is sufficient. A high carry bit is tested separately before modulo-64 subtraction. Quotient bits accumulate exactly. No wide machine register or external fallback is required.

The canonical shared c=0 provider can be imported as:

    import native_linux_mul_u64_u64_div_u64_scalar_v1(u64,u64,u64) -> (u64) effects(trap)

For original x86 semantics, the caller must establish nonzero divisor and quotient representability before using it; outside that domain this scalar returns the generic overflow sentinel rather than deliberately raising the x86 fault. A separate fit scalar evaluates the full a*b+c condition. The guarded buffer adapter mode0 returns generic U64_MAX plus overflow flag 1 for overflow (flag 0 for a valid quotient exactly U64_MAX); mode1 rejects unrepresentable x86 projection without writes. Zero divisor and malformed transport also reject without writes.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_wide_mul_div_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test compiles the exact original generic function and helpers extracted from full locked source, exercising native128 GCC O0/O2/UBSan as well as original 32-bit-digit and 16-bit-digit fallback sections forced under LP64 (not a claim of real ILP32 execution). It compiles the actual original x86 inline assembly with GCC O0/O2/UBSan on quotient-representable inputs. Independent Python arbitrary precision evaluates every row. Two isolated generic UBSan division-by-zero controls and two isolated original x86 numeric arithmetic-fault controls run with core dumps disabled; HIA guarded adapter never invokes undefined original domains. Two cold objects, actual three PLT32 relocations, both link orders, missing/type-mismatch controls and four same-name compiled semantic mutations are tested.

76,014 original generic comparison rows include 52,623 x86-representable and 23,391 generic sentinel cases; x86 projection rejects all latter with unchanged output in three linked replicas. 13,587 c=0 direct scalar comparisons and 201 other malformed/zero-divisor no-write calls are also checked. Scope ordinary x86-64 userspace value qualification only; no production caller or hardware/privileged operation.
