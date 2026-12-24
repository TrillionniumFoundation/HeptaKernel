# Linux narrow math64 mul/div and primitive values

The pinned original Linux v7.3.4 math64.h generic mul_u64_u32_div, mul_u32_u32 and add_u64_u32, the exact generic LP64 do_div macro, and original x86 mul_u64_u32_div inline are locked from full headers. The provider uses actual typed imports of the existing canonical div_u64 quotient and remainder symbols, preserving their source/blob/object identity rather than duplicating them.

For unsigned a and 32-bit multiplier m, form p0=(a low32)*m, p1=(a high32)*m + high32(p0); both fit u64. Divide p1 by nonzero d to get qhigh and rhigh. Divide (rhigh<<32)|(p0 low32) by d to get qlow, which fits 32 bits because rhigh<d. The full quotient is qhigh*2^32+qlow; its low64 is (qhigh low32)<<32|qlow. Thus original generic mul_u64_u32_div preserves only the quotient's low64 bits, not an overflow sentinel. The original x86 inline arithmetic faults when qhigh exceeds U32_MAX. A separate fit predicate establishes this boundary; the direct scalar returns the generic modulo value outside the x86 representable domain and must not be treated as an original x86 fault substitute. The adapter distinguishes generic projection with overflow flag vs x86-defined no-write refusal.

The ordinary mul_u32_u32 and add_u64_u32 primitives preserve exact full product and unsigned64 wrap sum respectively. Unknown selector, malformed length, out-of-width argument, and zero divisor are rejected without writing output.

Reproduce using ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_narrow_math_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

Exact original generic C functions and do_div macro are compiled with GCC O0/O2/UBSan; actual original x86 inline C arithmetic is separately compiled in the same three profiles and executed only on representable quotient inputs. 56,864 original generic divide rows include 38,815 x86-defined and 18,049 generic modulo overflow rows; all match independent arbitrary-precision model and actual native HIA across two identical cold object sets and both link orders. The two primitive helpers compare 20,081 and 20,108 rows. The x86 projection rejects 54,147 overflow calls with guarded output unchanged; one original generic zero UBSan and two isolated original x86 invalid arithmetic-fault controls (core dumps disabled), 210 other no-write guards, actual nine PLT32 relocations across the layered objects, missing/typed mismatch controls, and four compiled semantic mutations are measured.

Scope ordinary numerical values only; no production kernel, device or privileged path adoption.
