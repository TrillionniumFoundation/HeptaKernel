# Factor-redistributed polynomial rounding bounds

This statement is for the supplied finite ordinary polynomial values
and the strict defined signed-C domain of the original algorithm.
All performed divisors must be nonzero, every intermediate C
operation must be representable, and a zero total divider is treated
as the original source's one. No property is claimed for overflowing
or malformed descriptors.

For a term of degree k with coefficient c, successive multiplier
a=x/d and leftover divisor l, define exact rational z_j=c*a^j and
actual integer u_0=c, u_{j+1}=trunc(a*u_j). The latter equality
follows from the original strictly defined signed mult_frac:
quotient and remainder contributions to a*u_j have the same sign,
so the integer quotient contribution plus truncated remainder
contribution equals trunc of the whole rational. It does not
hold by merely checking that the final product fits.

Write e_j=u_j-z_j. Then e_{j+1}=a*e_j+epsilon_j,
|epsilon_j|<1 since truncation toward zero has this error.
With e_0=0 this gives |e_k| <= sum_{i=0}^{k-1}|a|^i,
strict for k>0 (an empty sum is zero). Taking the leftover division
then bounds its term error strictly by that geometric sum / |l| + 1.
Applying the exact checked accumulator and final truncating division
D gives the strict global rational approximation bound

  |actual - P(x)| < 1 + sum_terms(1 + sum_{i=0}^{k-1}|x/d|^i / |l|) / |D|.

Degree zero has empty inner sum; its unused distributed divisor
need not be nonzero. Signs may cancel between terms. Independently,
each stage never increases absolute magnitude beyond its exact
unrounded counterpart, and each approximate term has the exact term's
sign or is zero. Consequently for same-sign exact rational terms
the final integer result has the exact polynomial's sign or zero and
its magnitude is at most floor(|P(x)|). This is not guaranteed for
mixed-sign terms: cancellation can erase the exact sum while unequal
term truncations leave a nonzero integer, or vice versa.

The test below verifies this bound using exact rational arithmetic
on small deliberately defined copied descriptors, compares actual
original C and all three ordinary candidate pack entries (LP64 old
and linked, and explicit 32-bit projection), and reports real
nonzero cancellation examples. It neither changes original numerical
behavior nor claims any actual sensor, device, or kernel execution.
