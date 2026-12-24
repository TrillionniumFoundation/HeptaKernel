# Original mult_frac: exact unsigned discrepancy condition

Let W be the modulus of the unsigned uniform 32-bit or 64-bit
arithmetic profile, and x,n in [0,W), d in [1,W). For the exact
original mult_frac macro, put q=floor(x/d), r=x mod d. Its
machine-word result is

    V = ((q n mod W) + floor((r n mod W)/d)) mod W.

The mathematical unsigned quotient reduced to a word is

    T = floor(x n / d) mod W
      = (q n + floor(r n / d)) mod W.

The decomposition is exact because x=qd+r. Therefore, defining
B = r n and b = B mod W, the modular difference is

    (T−V) mod W = floor(B/d) − floor(b/d).

This right side is nonnegative since B≥b. Also r<d, hence
floor(B/d)<n≤W−1 whenever n>0; when n=0 the difference is zero.
In every case the difference is strictly less than W.

If B<W, then B=b and the result agrees exactly modulo W.
If B≥W, then B−b≥W>d, so

    floor(B/d) − floor(b/d) ≥ floor(W/d) ≥ 1.

Thus the original unsigned macro agrees with the mathematical
quotient modulo W **if and only if the remainder product r n
does not overflow one word**. A wrapped q n alone does not imply
a discrepancy modulo W. This characterization concerns the
modular quotient; an unrepresentable mathematical quotient itself
must still be reported separately rather than claimed to fit.

For uniform signed arithmetic in the original strict-defined
domain, C truncation toward zero gives x=q d+r, with q having
the sign of x/d and r having the sign of x (unless zero).
Both q n and r n/d therefore have the same sign as x n/d
or equal zero. For an integer A and a real B having the same
sign, trunc(A+B)=A+trunc(B). Consequently the original
q n+trunc(r n/d) is the mathematical quotient truncated toward
zero when all the actual C intermediates are representable
and division is defined. The mathematical final quotient
being representable alone is insufficient: the remainder
product can overflow while the final quotient fits.

These statements preserve rather than modify the original
unsigned wrap and signed strict/wrap behavior. The accompanying
executable independently checks reduced-width exhaustive unsigned
arithmetic, original GCC O0/O2/UBSan C and true ordinary i386
values on full-width samples, and the exact already-qualified
ordinary HIA pack. This is not a general compiler or
machine-code formal verification or production integration.
