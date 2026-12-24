# Basic reciprocal divide and reciprocal-scale numerical identities

This proof covers only the original **basic** unsigned 32-bit divisor
and dividend helpers, and reciprocal-scale. Advanced reciprocal generation,
actual JIT use, real kernel calls and machine-code formal verification
are outside the claim.

## Basic reciprocal_value and reciprocal_divide

Let W=2^32, 1≤d<W and 0≤a<W. Let l=ceil(log2 d), with l=0
for d=1. The original basic generator returns

    m = floor(W(2^l−d)/d)+1,
    sh1 = min(l,1),
    sh2 = max(l−1,0).

When d=1, m=1 and both shifts are zero, so the original dividend
helper returns a exactly.

For l≥1, 2^(l−1)<d≤2^l. The generator numerator W(2^l−d)
is at most W(W/2−1), below 2^64, so its u64 multiplication
is exact. Also W−W(2^l−d)/d = W(2d−2^l)/d >1
because the positive integer 2d−2^l≥1 and d<W.
Therefore m<W and m≥1; the original u32 cast is safe.

Set t=floor(a m/W). Then 0≤t≤a, so the original a−t
does not wrap and t+floor((a−t)/2)≤a. For l≥1 the original
dividend expression becomes

    floor((t+floor((a−t)/2))/2^(l−1))
    = floor((a+t)/2^l)
    = floor(a(W+m)/(W 2^l)).

The last equality uses the nesting property of floor at integer
division boundaries. Define K=W·2^l. The generator's exact
definition gives

    W+m = floor(K/d)+1 = K/d+epsilon,

where 0<epsilon≤1, including the case where K/d is integral.
Consequently the computed quotient is

    floor(a/d + a·epsilon/K).

Since a<W, the extra term is strictly less than
1/2^l ≤ 1/d. The distance from a/d to the next strictly larger
integer is at least 1/d. Thus floor cannot increase, and it cannot
decrease because the extra term is nonnegative. This proves the exact
identity for all positive u32 divisors and all u32 dividends.

The proof does not extend to arbitrary externally supplied multiplier
and shift tuples. The certified tuple is precisely the original
basic generator's result for the same nonzero divisor.

## reciprocal_scale

For 0≤a<W and 0≤e<W the original value is floor(a e/W).
The product a e fits u64, so the original multiply and shift
are exact. When e>0 its value q satisfies 0≤q<e; solving the
integer inequality q≤a e/W<q+1 gives the exact inverse bin

    ceil(qW/e) ≤ a ≤ ceil((q+1)W/e)−1.

The bins partition the full u32 input interval, and each is
nonempty because e<W. If e=0 the original returns 0; it is
not a point in the empty mathematical interval [0,0).

The accompanying executable independently exhausts reduced widths,
checks original basic C and the actual ordinary native pack
via a real external C consumer, and validates sampled inverse bins.
It does not modify the original arithmetic or declare actual
kernel ABI/production replacement.
