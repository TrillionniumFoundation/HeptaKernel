# Linux basic reciprocal_div: ordinary pure unsigned HIA values

The full original Linux v7.3.4 reciprocal_div.c, reciprocal_div.h, x86 and generic div64 headers are retained verbatim and locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. This candidate covers the basic reciprocal_value and reciprocal_divide numerical algorithms only, not reciprocal_value_adv, its JIT use, or any other subsystem or privileged execution.

For nonzero u32 divisor, l=bit_length(d-1), m=floor(2^32*(2^l-d)/d)+1, sh1=min(l,1), sh2=max(l-1,0). The scalar generator returns the exact m/sh1/sh2 packed value. The divide scalar preserves the original unsigned numerical operations on any u32 multiplier and legal shifts 0..31; an actual quotient identity is expected when using generated reciprocal metadata. For arbitrary metadata the output is only the original calculation, not a claim that an intended divisor exists. Since t=floor(a*m/2^32) <= a, both a-t and t+((a-t)>>sh1) are representable unsigned32 for legal shifts. The guarded adapter supports generated reciprocal mode (nonzero u32 divisor; reserved shift fields zero) and arbitrary valid struct mode. Encoded values outside the domain, invalid length and shift width are rejected without writing output.

Reproduce using ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_reciprocal_div_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The original full C file is compiled using the locked complete headers and minimal ordinary dependency shims; only the basic functions are executed, including the actual original LP64 do_div macro. The independent exact integer model separately verifies quotient identity against direct mathematical division for 482,427 rows (all 16-bit divisors with multiple dividend probes, full-width boundaries and seeded random quotient boundaries) and exact arbitrary-metadata numerical behavior for 95,536 rows. GCC O0/O2/O2+UBSan and two cold native objects, real PLT32 relocations and both link orders agree. Three separate UBSan processes confirm original zero-divisor or out-of-width-shift UB; 219 adapter invalid cases leave output unchanged. Missing provider, wrong typed import, and three compiled same-symbol semantic mutations are detected.

Scope: ordinary x86-64 userspace numerical candidates only. No production call-site, hardware privilege, advanced reciprocal or JIT claim.
