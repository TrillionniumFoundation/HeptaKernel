# Copied byte allowance arithmetic v1

This is a standalone ordinary userspace machine-code candidate for the positive
LP64 scalar domain of Linux 7.3.4 `calculate_bytes_allowed`, pinned at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. No device, live queue, request,
cgroup, clock, or scheduler is accessed. It does not enable real throttling
or replace the production Linux caller.

The ABI is a 24-byte little-endian snapshot (positive u64 bytes-per-second,
positive u64 elapsed jiffies, HZ profile 100/250/300/1000) and an 8-byte
little-endian result. Invalid shape, zero logarithm inputs, or a different HZ
profile return -22 represented as u64 without writing. The adapter refusals
are not Linux function return values.

The Linux guard uses floor logarithms and conservatively returns U64_MAX
when i+j-k>62. This includes representable exact quotient cases. Otherwise,
with i,j,k the floor logarithms of the positive arguments,
a*b/HZ < 2^(i+j+2-k) <= 2^64. The original x86 divq quotient is thus
representable and its divisor is nonzero. Do not evaluate zero-domain or
overflowing unguarded x86 arithmetic. The standalone HIA caller imports the
exact wide arithmetic provider already qualified in PR #442:
`src/linux_wide_mul_div_scalar_v1.hepta` at
`87640520ff92fc8827a828fca032a6a9b5aaa3cd`, Git blob
`581035503b3454b8cbb5fce7a286adecbe9e0261`. ABI:
`native_linux_mul_u64_u64_div_u64_scalar_v1(u64,u64,u64)->u64 effects(trap)`.
The source and object are hash-pinned by the verifier; no provider copy
or host arithmetic replaces the actual relocation.

Run with the ordinary compiler, exact external provider file, and flattened
full pinned sources in an isolated build folder:

    python tests/test_linux_blk_byte_allowance_v1_native.py --compiler /path/to/compiler --provider /path/to/linux_wide_mul_div_scalar_v1.hepta --original /path/to/pinned/sources --build /path/to/build

Use the source lock's basename alias for the x86 div64 header. The fixture
extracts the actual Linux guard, log helpers and macro, wide macro and x86
multiply/divide helper. Host fls/fls64 bindings are positive scalar helpers;
the original C is exercised under O0/O2/O2-UBSan for all four HZ profiles,
against independent Python big-integer arithmetic and two native builds with
reversed link order. Four compiled mutations, missing provider, wrong typed
signature, same-symbol incorrect provider, guard bypass, and no-write
refusals are tested. This is not evidence of live Linux integration or
whole-kernel completion.
