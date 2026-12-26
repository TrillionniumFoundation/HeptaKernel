# Finite-horizon integer rounding bound (ordinary supplied load recurrence)

Maintain the previous nonwrap domain L,A in [0,2^53-1], e in [0,2048], with constant supplied A. Put Q=2048, q=e/Q, and initial integer absolute error d=|L-A|. The serial original recurrence is X_0=d, X_(j+1)=floor(q X_j), and stays on its initial side of A. Write each discarded fraction r_j=q X_j-X_(j+1), in [0,1). Expanding the recurrence exactly yields
`0 <= d q^n - X_n = sum_{j=0}^{n-1} q^(n-1-j) r_j < S_n` for n>0, where `S_n=sum_{j=0}^{n-1} q^j`. For n=0 both errors vanish.

The accelerated original rounded-power routine has scaled result p=P/Q. For any two scaled operands a,b in [0,1], rounded multiplication is within epsilon=1/(2Q) of a*b, and its result stays in [0,1]. For exact operands alpha,beta in the same interval, `|ab-alpha*beta| <= |a-alpha|+|b-beta|`. Each bit-power square thus satisfies E_(j+1)<=2E_j+epsilon, E_0=0, so E_j<=(2^j-1)epsilon for the power corresponding to exponent 2^j. Multiplying selected bit powers, starting at exact 1, adds at most E_j+epsilon per selected bit. Summing those bounds gives
`|p-q^n| <= n/(2Q)`, also <=1 by the interval property. This argument applies for the entire supplied unsigned n width, with no wrapped multiplication in this conditional domain.

The accelerated error is Y_n=floor(d p), so 0<=d p-Y_n<1. Combining the two nonnegative rounding losses proves
`|Y_n-X_n| <= d min(1,n/(2Q)) + max(1,S_n)`.
For n=0 the true difference is exactly zero. This is a conservative finite-horizon bound, not an assertion of equality, deterministic closer-to-target direction, or practical acceleration gain. It explicitly separates coefficient rounding from repeated integer truncation. For a fixed supplied A, the signed actual result inherits the same absolute difference on either initial side of A.

Independent exact rational tests verify both component inequalities and the endpoint bound for 384 finite-horizon supplied cases with n=0..64, including exponents 0,Q and the three original constants, maximal nonwrap initial error, and 7,426 actual serial native steps. Three original C variants and dual cold native builds match: 7,810 total comparison cases. No floating tolerance is used. The tested finite sample reached bound ratio 1024/1967; this is an observation, not a general best constant. Original source and providers are unchanged, no actual scheduler or state is touched.

Replay `tests/test_linux_sched_calc_load_rounding_bound_v1_native.py --compiler <pinned> --build <empty-dir> --original <pinned-loadavg-source>`.
