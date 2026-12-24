# Integer square root: full fixed-width arithmetic invariant

For an even width W >= 2, set R = 2^(W/2), and input N in [0,R²).
At entry to a nonterminal iteration put m=p², p a power of two, and
let r denote the already chosen high root bits. The invariant is

* r is a nonnegative multiple of 2p;
* r² <= N < (r+2p)², r+2p <= R;
* the actual residual x=N-r² and y=2rp.

At the first fixed-width iteration p=R/2, r=y=0. The upstream C starts
at the highest nonzero base-four digit instead; all earlier fixed-width
iterations compare N < p², choose skip with y=0, and act as identity on N.
This also explains the C shortcut N<=1 without changing the result.

The trial b=y+m=(r+p)²-r². Thus the actual branch x>=b is equivalent to
N>=(r+p)². In the take arm r'=r+p, x'=x-b and y'=y/2+m=r'p;
in the skip arm r'=r, x'=x and y'=y/2=r'p. The comparison entails
r'²<=N<(r'+p)² in either arm. When p>1 the next step has p'=p/2,
m'=p'², y'=2r'p', retaining every invariant. When p=1 the loop exits
with y'=r' and r'²<=N<(r'+1)², so y' is uniquely floor(sqrt(N)).

No width-wrap is needed: using r<=R-2p, the trial is bounded by
2Rp-3p² <= R²/3 < R² (complete the square); y<=b,
and the updated y'<=b since y/2<=y. Residual subtraction is only
performed when x>=b. m is positive and at most R²/4, then shifts
toward zero. Every original unsigned add, shift and subtraction is
therefore exact in width W=32 or W=64. The typed result fits W/2 bits,
so the u32 projections for both widths are lossless. The old u64
argument of the 32-bit candidate first reduces modulo 2^32, as declared.

These are source-level algebraic invariants, not formal machine-code
or compiler verification. The executable check separately traces every
reduced-width input, tests width-edge original C and four real ordinary
pack ABI exports, and verifies that an altered expected comparison
fails. It does not claim native i386 HIA or production replacement.
