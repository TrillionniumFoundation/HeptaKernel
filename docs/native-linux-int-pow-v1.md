# Linux int_pow: ordinary native HIA candidate

Exact upstream Linux v7.3.4 (commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d), lib/math/int_pow.c; both the C source and its declaration header are retained under tests/linux_reference/int_pow_locked with blob and content hashes in the source lock.

The scalar HIA symbol preserves C unsigned wrap modulo 2^64, including 0^0 == 1, zero base, and all unsigned 32-bit exponents. The separate little-endian buffer adapter accepts exactly 16 input bytes and 8 output bytes, rejecting exponent words above UINT32_MAX and malformed lengths before mutation. Valid non-overlapping host buffers are a caller precondition; this adapter is not a user-pointer checker.

Reproduce using a compiler whose SHA-256 is f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_int_pow_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test compiles the complete unmodified original C file (only minimal userspace dependency headers shimmed), HIA twice into ordinary ELF, and three independently compiled HIA mutations. It compares scalar and guarded adapter outputs to GCC -O0, -O2, -O2 + UBSan and Python's modular exponentiation. Input immutability and output canaries are checked for success and refusal. This is an x86-64 ordinary userspace candidate, not a Linux kernel call-site adoption, boot result, or full Linux rewrite.
