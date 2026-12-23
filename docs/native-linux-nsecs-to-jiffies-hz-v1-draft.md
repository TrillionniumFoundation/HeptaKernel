# Linux nanoseconds to jiffies: supplied HZ profile

This draft implements the exact supplied-value arithmetic of nsecs_to_jiffies64
and its LP64 nsecs_to_jiffies alias from Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The HIA entry receives the build-time HZ
choice explicitly as a supplied u32 profile. It covers every integer profile
accepted by the pinned jiffies.h SHIFT_HZ range, 12 through 12,287.

## Interface and validation

Both exported entries accept raw_ns:u64, raw_hz:u64 and one exclusive mutable
output view. The output has exactly eight bytes, carrying a complete little-endian
u64 result. Success returns zero. raw_hz uses its low 32 bits. Admission checks
the exact view size first, then the lower and upper HZ bounds. Any refusal returns
raw u64 EINVAL (18446744073709551594) before a divider call or output store and
preserves the complete output root.

This is an explicit profile-selection interface: the Linux functions use a
compile-time HZ, while the HIA caller supplies that same profile value. The
configured-kernel caller must bind its actual HZ. Global jiffies acquisition,
timer configuration and scheduler state are separate integration obligations.

## Original-C arithmetic

The preprocessor branch order is retained:

1. If HZ divides 1,000,000,000, divide n by (1,000,000,000 / HZ).
2. Otherwise, if HZ is a multiple of 512, first multiply n by HZ at u64 width,
   then divide that wrapped product by 512, then divide by 1,953,125.
3. Otherwise, multiply n by nine at u64 width, then divide by
   floor((9,000,000,000 + floor(HZ / 2)) / HZ).

Branch two preserves the wrapped product before either division. For example,
HZ=1024 and n=18014398509481984 make the original n*HZ wrap to zero.
The preceding n=18014398509481983 returns 18446744073. HZ=512 takes the first
branch instead and retains the full n range without that intermediate multiply.

The generic branch retains Linux's rounded denominator and wrapped numerator.
At HZ=17, n=1000000000 yields 16. At HZ=300, n=2049638230412172402 makes
the nine-fold product wrap to a small value and yields zero. These literal
witnesses distinguish the original from reassociated, unbounded-multiply and
exact-rate alternatives.

The 64-round unsigned divider is the complete previously qualified
clock_mult_shift private divider with only its function name changed. Every
divisor is nonzero and fits u32 after profile validation. The divisibility check
uses floor(1e9/HZ)*HZ, whose product cannot overflow. The generic denominator's
numerator is at most 9000006143, and its quotient is positive and at most
750000000 within the admitted profile range.

## Source bounds and planned validation

The draft HIA has three functions, 17 blocks and 108 instructions. The LP64
alias calls the primary entry, which makes at most three sequential divider
calls. Maximum simultaneous depth is three frames; conservative interpreter
limits are 8192 transitive instructions and 1024 blocks. These are source-text
bounds, independent of later machine-stack qualification.

The planned deterministic corpus has 14,828 cases. It covers all 12,276 admitted
HZ profiles, both exported forms, 32 selected profile grids, exact multiplication
wrap boundaries, low-32 profile aliases, full-width ns boundaries, invalid
profiles, output-shape precedence and a fixed seeded sequence. Twenty-five
separately calculated literal cases are retained as fixed integers.

This draft is unexecuted. Complete input binding, typed-text controls, compilation,
native integration and configured-kernel use remain subsequent work.
Full Linux acceptance remains HOLD.
