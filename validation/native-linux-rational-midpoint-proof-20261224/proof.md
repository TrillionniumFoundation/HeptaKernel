# Original rational approximation: nearest-value domain and wrap exception

This is an algebraic characterization of the numeric rational_best_approximation
continued-fraction candidate, not a change of Linux's unsigned behavior.
We consider unsigned word modulus W (2^32 or 2^64), input numerator
N in [0,W), denominator D in [1,W), and both numerator/denominator
limits P,Q in [1,W). Zero bounds or denominator zero are explicitly
outside this theorem; the original candidate preserves their raw
behavior separately. The original and candidate source identities are
pinned by the accompanying executable.

## Convergent invariants and overflow bounds

Use vectors u=(p0,q0), v=(p1,q1) initialized to (0,1),(1,0),
and complete quotient n/d initially N/D. Before each step the
exact integer identities are

    N = p0 d + p1 n,
    D = q0 d + q1 n,
    |p0 q1 − p1 q0| = 1.

They hold initially. With a=floor(n/d), r=n−ad and w=u+a v,
the update is u←v, v←w, n←d, d←r. Substitution gives
the two identities unchanged, and the determinant changes sign.
The denominator strictly decreases when d>0, so the original
loop terminates.

Products and addition forming w are nonnegative. Immediately
after its computation N=p2 d + p1 r and D=q2 d + q1 r, with
d≥1. Hence p2≤N, q2≤D and all constituent additions/multiplications
fit a word. Euclidean division n=ad+r also cannot overflow ad.
If the loop stops at remainder zero after accepting w, the
output is the exact target ratio (its denominator is positive).
For N=0 the first convergent 0/1 is exact and accepted.

If w first exceeds either limit, the previous vectors survived
the bound checks (including the initial vectors coordinate-wise,
since P,Q≥1). The subtractions P−p0 and Q−q0 are nonnegative.
The computed t is the largest nonnegative integer with u+t v
inside both limits. Because w exceeds a limit, t<a. Consequently
the products/additions forming u+t v also fit a word. The two
products in the midpoint tie condition, q0 d and q1 r, cannot
overflow: each is bounded by D=q0 d+q1(ad+r)≤W−1.

## Correct nearest bounded rational on the unwrapped midpoint domain

When q1=0, this is the initial step and the target N/D is at
least a>P. The maximum possible feasible ratio is P/1, so the
original's first-iteration special choice is optimal.

Otherwise q1>0 and q0≤q1: after the first accepted step the
previous denominator is zero and the latest denominator is one;
each subsequent Euclidean quotient a≥1 preserves that order.
The target R=(p0+p1 x)/(q0+q1 x), where x=n/d=a+r/d,
lies between v and the semi-convergent s=u+t v because x>t.

There is no feasible rational strictly between s and v.
Indeed the determinant ±1 means any integer numerator/denominator
vector strictly between these slopes has an integer representation
αu+βv with α≥1, β>tα. Its nonnegative coordinates are at least
those of u+(t+1)v, which violates one of the bounds by maximality
of t. (If s has zero denominator, it is interpreted as the
positive infinite boundary.) Every other feasible ratio is
outside that interval or equal to an endpoint; therefore one
of the finite endpoints is a closest feasible ratio under
absolute error.

The determinant also gives the two absolute distances

    |R − v| = 1 / [q1 (q0+x q1)],
    |R − s| = (x−t) / [(q0+t q1) (q0+x q1)].

If s has denominator zero (possible only when q0=0 and t=0),
it is not a feasible ratio and is not chosen by the midpoint
test; in this case a≥1 and 2t<a. Otherwise s is strictly closer
if and only if (x−2t) q1 < q0. Since q0≤q1 and 0≤r<d:
- 2t>a implies strict closeness of s.
- 2t<a implies s is not strictly closer.
- 2t=a reduces to q1 r < q0 d, exactly the original tie expression.

A true distance tie retains v, as in the original.

## Exact characterization of remaining midpoint wrap on positive limits

All previous arithmetic is bounded as above, but the unsigned
expression 2u * t wraps if t≥W/2. The initial step short-circuits
that expression when q1=0. For q1>0 and t≥W/2, its wrapped
value 2t−W is strictly smaller than a because
2t−W≤t−1<a. Thus the original selects v. In unbounded arithmetic
2t≥W>a, so s is strictly closer. This is a genuine original
unsigned profile deviation, not a candidate implementation bug.

For q1>0, t<W/2 the midpoint comparison is exact, so the original
result is one of the mathematical nearest feasible ratios.
For t≥W/2 the divergence is guaranteed by the above inequalities,
not inferred from sample counts.

The executable independently brute-forces all feasible denominators
for small unsigned-width inputs and validates these predictions,
including true ties and the midpoint wrap witnesses. Exact ordinary
LP64 original C and actual i386 original C are compared with the
already-qualified HIA pack on explicit full-width witnesses.
This proves a restricted mathematical value statement, not the
original full kernel call ABI or machine-code compiler correctness.
