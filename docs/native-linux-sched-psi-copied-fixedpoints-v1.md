# Conditional ordinary supplied percentage recurrence: integer fixed-point interval

This concerns only the original copied numerical `calc_avgs` expression, never actual PSI collection, polling, triggers, scheduler state, or control. Hold ordinary supplied sample time t and period T constant with 0<=t<=T<=2^32-1 and T>0, so the original sample integer percentage target is P=2048 floor(100t/T), between 0 and 204800. Hold a nonnegative supplied m<=2^31-1 missed-period count constant and one original exponent e (1677, 1981, 2034). Put Q=2048, q=e/Q, and p=rounded fixed_power(e,11,m)/Q, including p=1 for m=0. On supplied x in [0,P] the original fixed-power pre-decay and then directional load rounding give the exact map
`F(x)=P-floor(q(P-floor(p*x)))`.
All integers are in the previously established nonwrap domain.

The map takes [0,P] into itself, is nondecreasing, and integer one-Lipschitz: its inner floor of p*x advances by 0 or 1 per unit x (0<=p<=1), and the outer floor likewise changes by at most one. Therefore g(x)=F(x)-x decreases by 0 or 1 per unit, with g(0)>=0 and g(P)<=0, so its zeros form a nonempty contiguous integer interval [l,h]. Both endpoints can be found by monotone binary search on g; every integer inside is fixed. Starting from below l, every iterate increases at least one until l, never jumps above it by monotonicity. Symmetrically, from above h the iterates decrease until h. In particular starting from 0 and P reaches the respective endpoint within at most P iterations. This proves finite convergence but not necessarily a unique fixed point. For m=0 the exact previous calc_load result gives unique P.

The corresponding unrounded affine fixed point is x*=((1-q)P)/(1-q p). The inner discarded fraction is in [0,1); the outer upward rounding contributes [0,1). Thus the combined error of F(x) versus q p x+(1-q)P lies strictly between -q and 1. Every integer fixed x satisfies
`x* - q/(1-q p) < x < x* + 1/(1-q p)`.
This is a conservative exact rational interval, not a continuous-model approximation claim.

Actual pinned original C and ordinary native HIA confirm the following fixed intervals for supplied percentage 100 and one missed-period step:
- e=1677: [112597,112601]
- e=1981: [104095,104111]
- e=2034: [102693,102810] (118 distinct integer fixed values).

The 118 observed width is not a universal maximum. Other directed intervals and binary-search endpoint tests are recorded; exact Fraction arithmetic independently checks all rational inequalities. 2,992 original C/native comparison rows include 336 endpoint pairs across settings and 2,544 actual prior-result-fed steps from abstract low/high starts to fixed endpoints. The immutable original source and all five existing native providers are unchanged. This is not a claim that actual PSI reaches these abstract values or a recommendation to change its numerical behavior.

Replay: `tests/test_linux_sched_psi_copied_fixedpoints_v1_native.py --compiler <pin> --build <empty-dir> --psi-original <pin> --math-original <pin> --loadavg-original <pin>`.
