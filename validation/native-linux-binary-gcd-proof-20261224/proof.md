# Binary GCD: nonzero numeric branch and finite iteration bound

Consider only the pinned original pure arithmetic binary_gcd body,
with W-bit nonzero unsigned inputs a0,b0. The caller's ordinary
zero-input result a0|b0 is handled separately. No surrounding
selection/dispatcher is used. Write s=v2(a0|b0)=min(v2(a0),v2(b0)).
After removing both individual factors of two, the pair consists
of positive odd numbers A,B, and gcd(a0,b0)=2^s gcd(A,B).

At each loop both compared values are odd (a freshly normalized,
b retained odd). If either is 1, the odd gcd is 1, with return
(a0|b0)&-(a0|b0)=2^s in unsigned arithmetic. If A=B, the return
A<<s is the exact gcd; it is <=min(a0,b0), so it cannot overflow
or require a shift >=W. Otherwise swap if necessary so A>B.
Their positive difference is even, and replacing A by the odd
part of A-B preserves gcd with the odd B. No subtraction wraps,
the next input to FFS is nonzero, and FFS counts are in [0,W-1].

Let S=A+B at the point of both odd normalizations. In the
subtract branch the next normalized sum is

  oddpart(A-B) + B <= (A-B)/2 + B = S/2.

Thus after k subtract branches the sum is at most S0/2^k and
always >=2. Moreover, after any subtraction, the preserved B
is at least 3 (the unit case already exited), so that next sum is
at least 4. Since S0<2^(W+1), any positive k satisfies
k < W-1. Thus k<=max(0,W-2), and the loop must terminate. The bound is sharp for W>=3: choose A=2^W-3 and B=3.
The difference 2^W-6 is exactly twice the odd 2^(W-1)-3.
The same relation repeats until the normalized larger input at
W=3 is 5 and its next normalization yields 1, giving W-2
subtractions. This is a bound on original numerical subtract iterations,
not a machine-cycle or actual production scheduling bound.

The checker exhausts the entire reduced-width pair domain and
checks the invariant against the mathematical gcd. It then invokes
the isolated original C arithmetic body with ordinary zero wrapper
on 32/64-bit numeric inputs, plus four existing ordinary external
machine-code exports (binary and Euclidean). The actual target
i386 original selected body and FFS provider were already qualified
by the separate original receipt. This proof neither uses nor
claims any external dispatch, privileged state, kernel integration,
or native i386 HIA.
