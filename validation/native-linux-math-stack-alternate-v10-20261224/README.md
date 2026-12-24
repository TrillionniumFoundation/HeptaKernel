# Ordinary math stack alternate v10

This replaces only the v1 ordinary typed round-power alternative within
v9; 22 replacement objects, 70 original object bytes, 221 unchanged
exports, 231 exact typed edges and 531 actual PLT32. All earlier sources
and qualification evidence remain unchanged.

Flags no longer need to calculate the bit index to test a literal shift.
Upward literal rounding uses the promoted signed/unsigned decrement:
for the original normalized decrement d, exponent is 1 for d<2,
otherwise bit_length(d); it is invalid precisely when d is nonnegative
and at least half the word range. The exact literal n==1 exception is
retained. Literal downward wide shifts cannot exceed 63; narrow ones
fail precisely for nonnegative n>=2^32. The original signed decrement
UB bit is equivalent to the promoted signed minimum input. Binary
width, zero-documentary, signed-negative and truncation flags are
retained separately from shift refusal. Value no longer calls the full
flag calculation: it validates type/profile/mode, keeps the dynamic
zero/top guards, scans only nonzero inputs via the canonical FLS
provider, checks the original exponent bound before shifting. Original
signed-wrap literal values and C-defined zero literal values are kept.
No actual address/allocator/privilege or device operation is involved.

Complete 22968-row historical original C and independent model transcript
2627ac7a1f0c16e91d2a17298ef3c0b81acb67c50aaf067072f279783d7c73b6
matches original native, earlier v1 and both new link orders, with
4702 dynamic defined host rows per C profile, 3432/2983 original strict
literal assertions, 189 actual i386 dynamic cases and original
compile-time/wrap/UB controls. Five compiled mutants and four missing
providers refused. Original external 221-symbol C ABI replay passed.
Actual raw bounds 4080/3888 yield 16360/15784 under original unchanged
3*(raw+8)+4096<=16384 user-space planning condition. This does not claim
any real kernel stack or production replacement; independent combined
scalar guard is separate.
