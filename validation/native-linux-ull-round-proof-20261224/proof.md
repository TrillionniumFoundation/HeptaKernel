# ULL rounding quotient: exact unsigned documented domain

For unsigned W-bit dividend n, positive unsigned divisor d<2^W,
and an offset c in [0,d), consider the original modular numerator
A=(n+c) mod 2^W and quotient floor(A/d). Write M=2^W-1.

* If n<=M-c, A=n+c and the original quotient is the exact
  mathematical quotient floor((n+c)/d).
* If n>M-c, then 0<=A<=c-1<d. The original quotient is zero,
  whereas the mathematical quotient is positive because n+c>=2^W>d.

Thus the exact divergence set is the final c dividend values,
independently of the divisor's factorization. With c=0 this gives
downward rounding with no divergence; with c=d-1 it gives upward
rounding; with c=floor(d/2) it gives nearest with ties up for even d.
Odd d has no integral halfway case. For d=1 all three are exact.

The pinned Linux source for DIV_ROUND_UP_ULL computes unsigned
(n+d)-1. At n=M-(d-1), the intermediate n+d wraps to zero and the
subtraction wraps back to M, so the intermediate addition's carry
alone is NOT a valid indicator of wrong semantics. The final
mathematical numerator test is necessary. The original behavior is
retained rather than silently replaced by an overflow-free formula.

For documented u64 dividend and positive u32 divisor the source
expressions use unsigned arithmetic and the do_div narrowing retains
d exactly. This proof excludes zero divisor and off-contract mixed
types; their profile-specific behavior remains covered separately.
The actual external C check compares the locked source macros
and both ordinary typed value/status entries on threshold neighbors,
including d=1, d=UINT32_MAX, division near exact multiples, and
the final wrap band. It does not claim kernel replacement.
