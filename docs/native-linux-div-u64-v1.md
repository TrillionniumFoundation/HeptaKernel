# Linux div_u64 and div_u64_rem: ordinary native scalar provider

Original Linux v7.3.4 include/linux/math64.h is retained and content/blob locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. This candidate implements the exact LP64 branch div_u64_rem and common div_u64 numerical behavior for a nonzero u32 divisor. The quotient and remainder are separately exported with a typed ABI:

    import native_linux_div_u64_scalar_v1(u64,u32) -> (u64) effects(trap)
    import native_linux_div_u64_remainder_scalar_v1(u64,u32) -> (u32) effects(trap)

Callers must establish a nonzero divisor before either native scalar call, as in the original C defined domain. Remainder is n - q*d; since q is floor(n/d), q*d <= n, so no overflow. The separate checked little-endian buffer adapter imports the two symbols through real ELF relocations and emits both outputs. It rejects encoded zero or greater-than-u32 values and malformed sizes before writing. The scalar does not implement the original unchecked remainder pointer write ABI; the adapter gives both values atomically as a numerical projection.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_div_u64_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test extracts only the exact LP64 div_u64_rem and common div_u64 inline definitions from the locked full header, adds userspace type aliases, and compares GCC O0/O2/O2+UBSan to independent Python divmod. Two cold provider and adapter objects are identical; actual external R_X86_64_PLT32 relocations are inspected, forward/cold/reverse linking is executed on the full corpus, wrong typed import and missing provider are refused, and separately compiled same-symbol wrong arithmetic providers are detected. Original divisor-zero UB is checked in a separate UBSan process; the adapter never calls a scalar on a zero divisor. Output canaries and input immutability are checked. Only ordinary LP64 userspace is tested; 32-bit architecture-specific implementations, live kernel caller adoption and kernel boot are not qualified here.
