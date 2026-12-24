# Linux iter_div_u64_rem: exact ordinary loop and optimized value projection

The original Linux v7.3.4 lib/math/div64.c wrapper and include/vdso/math64.h complete source are content/blob locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The source's repeated subtraction deliberately includes an asm compiler barrier to prevent optimization into modulo. Mode0 implements the original arithmetic loop exactly (including u32 quotient wrap). Mode1 is a separately identified value optimization through the earlier canonical typed div_u64 quotient/remainder provider, not a claim of the same timing, instruction count or production call-site suitability.

For nonzero d, repeated subtraction terminates when dividend < d. After k iterations remaining = n-k*d and returned u32 counter = k mod 2^32. Therefore the original exact mathematical result is (floor(n/d) mod 2^32, n mod d) for every nonzero u32 divisor. Mode1 uses that identity through two real native external calls to the already qualified provider (exact commit/blob and source/object hashes in the lock). Divisor zero in the original loop causes no progress and does not terminate; it is rejected before either HIA path, without executing a hanging original test. Malformed selector or width/length also rejects before writes.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_iter_div_u64_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The exact original wrapper and exact __iter_div_u64_rem inline extracted from the full locked source are compiled GCC O0/O2/UBSan. 5,906 measurable bounded-quotient rows compare the original C loop, HIA exact loop, optimized HIA and independent Python integer model. 30,006 full-width rows, including 15,100 quotient-wrap cases, are tested separately against Python and optimized native mode only; the original slow loop has not been run for billions of iterations. Two cold builds and forward/reverse link values agree; two actual PLT32 external relocations, missing and typed-mismatch refusal, three compiled semantic mutations and 204 adapter no-write guard calls are checked.

Scope ordinary userspace value semantics; no claim of original large-quotient runtime, device/privileged behavior or live kernel caller adoption.
