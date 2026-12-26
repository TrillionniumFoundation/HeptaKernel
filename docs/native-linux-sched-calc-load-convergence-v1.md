# Conditional exact integer convergence and accelerated-path inequivalence

For ordinary supplied LP64 unsigned values, put `Q=2048`, `B=floor((2^64-1)/Q)=2^53-1`. Assume a constant supplied target A, initial load L, both in [0,B], and integer supplied exponent e in [0,Q]. The original `calc_load` numerator before directional rounding is L e + A(Q-e); all multiplications and its sum fit because they are nonnegative and their sum <=BQ. Even with the original optional addition Q-1, the numerator is <=BQ+Q-1=2^64-1. This condition therefore excludes unsigned wrap in the original formula.

Write d=L-A. For d>=0 the quotient is A+floor(e d/Q) (equality L=A is unchanged even with upward rounding). For d<0 the original upward rounding instead gives A-floor(e|d|/Q), because ceil(A-e|d|/Q)=A-floor(e|d|/Q). Thus
`L_next=A+sign(L-A)*floor(e*abs(L-A)/Q)`.
The next value remains between L and A, so the no-wrap condition is invariant under serial application with constant A. For e<Q and d!=0 the new integer error is strictly smaller; convergence to A is finite, no later than |d_initial| serial steps, and |d_k| <= (e/Q)^k |d_initial|. For e=Q the copied recurrence is identity. These are mathematical properties of the supplied integer recurrence only, not a live load convergence assertion.

The original accelerated `calc_load_n` computes a rounded fixed-point power P by repeated squaring before one calc_load. P remains in [0,Q] under these conditions: each rounded product floor((x*y+Q/2)/Q) for x,y<=Q stays <=Q. It therefore shares the interval/no-wrap property, but is not generally exactly n serial calc_load applications; intermediate rounding differs. Neither method gives a universal closer-to-target ordering. Exact pinned original C and actual native HIA give these two explicit counterexamples:
- (L=2,e=1884,A=0,n=2): serial 0, accelerated 1 (farther).
- (L=1086,e=1884,A=0,n=2): serial 919, accelerated 918 (closer).
The no-wrap domain is essential: L=2^64-1,e=Q,A=0 returns B by actual original unsigned wrap, not identity.

The two existing typed scalar providers are unchanged and their exact source/object receipts are checked. 8,849 comparisons: 4,501 one-step cases, 4,211 actual serial steps (136 supplied streams), 136 accelerated endpoints and one outside-domain wrap witness, all with three original C builds and dual cold native builds plus independent integer equations. In the observed streams, acceleration is farther in 23 cases, closer in 63, equal in 50; this finite sample is not a universal performance or quality ranking. The additional n=0/n=1 checks are not included in the count. No actual scheduler, time or load state is read or modified.

Replay `tests/test_linux_sched_calc_load_convergence_v1_native.py --compiler <pinned> --build <empty-dir> --original <pinned-loadavg-source>`.
