# Linux math64 LP64 remaining division family: ordinary native scalar provider

The pinned Linux v7.3.4 full include/linux/math64.h retained by the div_u64 candidate supplies exact LP64 inline div64_u64, div64_u64_rem, div_s64_rem, div64_s64, div64_s64_rem and common div_s64. This separate provider adds all remaining quotient/remainder numerical operations in six typed exports (see ABI manifest). Each scalar requires a nonzero divisor and signed scalar operations exclude LONG_MIN/-1. Signed division truncates toward zero. For a C-defined divide the product q*d is representable and the exact remainder n-q*d has the dividend sign or is zero. Signed i32 remainder results fit that type, and the buffer adapter sign extends them to i64 encoded bits.

The adapter imports the six independent native symbols and rejects malformed lengths, unknown kind, zero divisor, misencoded signed-32 divisor, and LONG_MIN/-1 *before* calling a scalar or writing output. This status contract makes undefined C domain explicit; it does not claim the original returns an error.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_math64_div_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test extracts exact inline original function definitions from the full content-locked header, compares compiled GCC O0/O2/O2+UBSan to independent Python signed-truncation and unsigned divmod, and proves all six actual R_X86_64_PLT32 relocations, identical cold builds and forward/reverse link semantics. It checks 66,290 unsigned64/64, 97,874 signed64/32, and 170,249 signed64/64 comparisons across bit-boundary Cartesian and random rows; 5 original undefined cases separately execute under UBSan; 222 adapter no-write refusals; missing provider and wrong typed import rejected; three same-name semantic mutants detected. No kernel raw pointer semantics, 32-bit arch-specific code, live Linux integration, or hardware privileges are claimed.

Shared caller ABI:

    import native_linux_div64_u64_scalar_v1(u64,u64) -> (u64) effects(trap)

Other typed exports are listed in compatibility/native-linux-math64-div-v1-abi.json.
