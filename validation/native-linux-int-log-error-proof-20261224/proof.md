# Original integer logarithms: rigorous global numerical error bounds

This argument is for the already qualified ordinary positive u32 input
domain, with original Q24 output and the fixed Linux table. It does not
alter the table, constant or interpolation to make the result more
mathematically accurate. Input zero remains the original special value
zero (the actual mathematical logarithm is undefined). Original
warning behavior and kernel call routing are separate issues.

## Exact table rounding

For 1≤z≤2 put r=(z−1)/(z+1), 0≤r≤1/3. The identity

    ln z = 2 Σ(k≥0) r^(2k+1)/(2k+1)

has positive terms. After N terms the exact remaining tail is at most

    2 r^(2N+1) / ((2N+1)(1−r²)).

Thus rational partial sums and this rational tail bound give rigorous
upper/lower values. The executable uses N=32 and exact rational
arithmetic to compare every original table element T_i with the
interval for 65536 ln(1+i/256)/ln2: the full interval lies strictly
between T_i−1/2 and T_i+1/2. The endpoint T_256=65536 is exact.
All effective table increments including the final modulo increment
are positive and less than 512. Therefore the original unsigned
interpolation multiplication (23-bit residual times table increment)
is less than 2^32 and cannot wrap. The final table step's masked
subtraction exactly represents T_256−T_255.

## Global intlog2 bound

For positive input x, let k=floor(log2 x), 0≤k≤31, and
z=x/2^k in [1,2). Original leading-bit normalization computes the
integer significand z·2^31 exactly. For consecutive table points
z_i=1+i/256 and z_(i+1), let α=256(z−z_i), 0≤α<1.
The original Q24 interpolated table result is

    H = k·2^24 + 256 T_i + floor(256 α(T_(i+1)−T_i)).

The unrounded mathematical target A=2^24 log2 x consists of
k·2^24 plus 2^24 log2 z.

The table rounding error after interpolation is a convex combination
of the endpoint rounding errors, in [-128,128] Q24 counts.
The integer floor contributes an error in (-1,0].

For f(z)=log2 z, f''(z)=−1/(z² ln2). The chord interpolation of a
concave function never exceeds f. On a grid interval of size h=1/256,
the maximum gap between the chord and f is bounded by
h² max|f''| /8, by the standard second-derivative interpolation
remainder (or two applications of the mean value theorem).
In Q24 units that is at most 32/ln2. The positive-term rational
series proves ln2 > 2/3, hence 32/ln2 <48.

Combining these contributions for every positive u32 input,

    −177 < H−A ≤ 128   (Q24 counts).

The proof is not an observed-sample maximum. The interval support,
integer overflow bound and coefficient argument apply to the full
positive u32 domain.

## Global intlog10 bound

Let α=log10 2 and β=646456993/2^31, the exact original factor.
Using ln10=ln(5/4)+3 ln2, the same rational intervals establish

    0 < α−β < 2^−32,   0 < β < 302/1000.

The original result is G=floor(β H). Since A<2^29 for any positive
u32 x, the factor discrepancy (β−α)A lies in (−1/8,0).
Writing H=A+e gives

    G−αA = βe + (β−α)A − fraction(βH).

The floor term lies in (−1,0], and −177<e≤128 as above. Therefore

    −55 < G−2^24 log10 x <39   (Q24 counts).

This is an analytic error bound for the original numerical formula,
not a claim that it rounds to the nearest mathematical logarithm.
For example the locked upstream KUnit data records intlog10(10)
as 16777225 rather than 16777216; that original value is preserved.

The accompanying executable verifies the table and constant bounds
without floating-point approximations, checks actual original C
O0/O2/UBSan and exact native pack at every table-bin edge/midpoint
and across powers of two, and proves each sampled discrepancy
against rational logarithm bounds. This does not constitute a
formal compiler or machine-code verification, real kernel warning
handling, or production replacement.
