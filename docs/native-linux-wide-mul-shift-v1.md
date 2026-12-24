# Linux math64 unsigned multiply-shift family: shared ordinary limb provider

The pinned Linux v7.3.4 include/linux/math64.h and include/vdso/math64.h supply the exact original native128 and fallback inline definitions of mul_u64_u64_shr, mul_u64_u32_shr and mul_u64_u32_add_u64_shr. Both files remain content/blob locked to 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

A new independently linkable wide product provider exposes exact low/high limbs of a*b+c. The high-limb body is mechanically identical, except symbol name, to the prior verified wide-div internal helper; the existing wide-div source/object used by another caller is intentionally frozen unchanged. The three canonical shift scalars import both product symbols. For shift in 0..127 they return low64 of exact unsigned 128-bit product shifted right: low at zero; low>>s | high<<(64-s) for 1..63; high>>(s-64) for 64..127. The adapter separately selects original native128 or fallback profiles and validates their domain before calling a scalar.

Original profile differences are not erased:
* Native128 shifts must be <=127.
* Original wide u64*u64 fallback permits all u32 shift values, using high>>(shift&63) at and above 64. At a=b=2^63, shift128 original fallback returns 2^62 whereas mathematical 128-bit shift yields zero; mode1 preserves this original fallback result.
* Original narrow fallback u64*u32 (including addend variant) shifts require shift<=63, and if high32(a)!=0 then shift<=32. Larger shifts otherwise reach undefined C shift operands. The adapter rejects them without writes. These source-defined domains are distinct from wide mathematical possibilities.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_wide_mul_shift_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test extracts exact original conditional sections from both full locked headers, compiles native128 and fallback each GCC O0/O2/UBSan, separately verifies 128-bit limb reconstruction against independent Python arbitrary precision and actual original values across six modes. 115,300 rows include full shift boundaries, fallback defined out-of-native-width behavior, legal narrow fallback cases and seeded random values. Seven isolated original UBSan controls confirm undefined shifts; 222 adapter no-write checks, two cold product/shift/adapter equivalents, forward/reverse native link, five actual external PLT32 relocations across both layers, missing product and wrong typed import checks, and four compiled semantic mutations are measured.

Ordinary x86-64 userspace numerical values only; not a kernel call-site or full platform adoption claim.
