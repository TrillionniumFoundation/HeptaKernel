# Linux math64 rounding numerical helpers: shared ordinary typed arithmetic

The exact Linux v7.3.4 math64.h macros DIV64_U64_ROUND_UP, DIV_U64_ROUND_UP, DIV64_U64_ROUND_CLOSEST, DIV_U64_ROUND_CLOSEST, DIV_S64_ROUND_CLOSEST and mul_u64_u64_div_u64_roundup, together with inline roundup_u64, are retained in the content/blob-locked header. The candidate imports existing canonical ordinary div_u64, div64_u64, div_s64 and wide multiply-add-div quotient/fit providers; their source/blob/compiler-object identities are verified and unchanged.

The original unsigned rounding expressions perform addition modulo 2^64 before division. They are not always mathematically correct ceil/nearest for large values. For example round-up and closest of UINT64_MAX/2 both return 0 in the original full-width macros due to wrap, although the mathematical answer is 2^63. This behavior is intentionally preserved and independently measured (not silently fixed).

Signed closest follows the original sign test of x and d, truncates d/2 toward zero, then adds or subtracts. Mode5 rejects strict signed adjustment overflow and division MIN/-1 before writes. Mode6 preserves the original GCC kernel -fno-strict-overflow adjustment wrap, but still rejects undefined MIN/-1 and zero divisors; the original kernel profile's MAX/2 closest result is -2^62 rather than mathematical +2^62. Narrow signed d must be correctly sign-extended i32. The original strict profile agrees with independent mathematical rounding in every valid tested signed row. Wide round-up uses exact a*b+(d-1) and the original generic U64_MAX sentinel, with explicit overflow flag; the x86 projection refuses unrepresentable quotient before calling arithmetic.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_math64_round_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The exact original macros and LP64 inline dependencies are compiled GCC O0/O2/UBSan; signed strict and Linux GCC -fno-strict-overflow profiles are separately exercised. Wide original generic C and original x86 inline arithmetic are separately compiled in three profiles on their defined domains. 377,093 valid rows across nine modes agree with independent Python exact wrapping arithmetic and three linked HIA builds; 5,822 original domain-refusal rows cause 17,466 no-write calls. Six original signed undefined subprocess controls and two kernel wrap UBSan nonfailure controls verify the original difference. The test separately computes mathematical rounding discrepancy counts (recorded in receipt), tests original unsigned and signed wrap witnesses, 216 malformed/zero-width guard calls, actual six PLT32 relocations, typed mismatch/missing dependency refusals, and five compiled semantic mutations.

Scope ordinary numerical values, not live Linux call-site or production adoption.
