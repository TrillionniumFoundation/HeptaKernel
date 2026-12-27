# Fixed-coordinate numeric error bound (documented integer degree domain)

Let S=65536. For the pinned Linux 18-iteration integer coordinate
routine with integer argument -180<=theta<=180, the quadrant reduction
is exact: it chooses an equivalent angle t in [-90,90] and a final
coordinate sign. This statement uses the original GCC kernel-wrap profile
for negative signed left shifts; strict C is claimed only for [0,180].
No claim is made here for arbitrary wrapped inputs outside this domain.

Let T_k be the original table, alpha_k=atan(2^-k), and
a_k the accumulated integer angle in Q16 degree counts. The exact
alternating-series rational bounds on pi and atan in the checker verify
|T_k - S * 180 * alpha_k/pi| <= 1/2 for each table entry.
The greedy sign is positive when t*S>a and negative otherwise.
For e=|t*S-a| the next residual is |e-T_k|. Therefore the
recursion B' = max(T_k,B-T_k), starting B=90*S, gives a universal
final bound B=29 counts. The corresponding true-angle discrepancy is
at most (29+18/2)/S degrees, independent of tie choice.

Each exact step matrix is [[1,-d*2^-k],[d*2^-k,1]], d in {-1,+1}.
It is an exact rotation times the gain sqrt(1+4^-k); its Euclidean
operator norm is that gain. The product gain G satisfies G<5/3
by an exact rational product of squared gains. The pinned constant
g=39797 is within 1/2 of S/G, also checked using squared rational
inequalities. The ideal vector resulting from the same decisions
thus has radial error <=G/2. Each integer arithmetic right shift
in the actual step rounds down; its error is strictly less than one
coordinate count. Step zero is exact, and each later integer vector
perturbation has Euclidean norm <sqrt(2)<3/2. With remaining gains
bounded by G, total accumulated perturbation is <17*(3/2)*(5/3).
At every intermediate step the norm is bounded by g*G plus this
perturbation (< 66400), so signed integer coordinate arithmetic cannot
overflow. The partial angle sum is also bounded by sum(T_k)<2^31.

Unit-vector chord distance never exceeds the angle difference in
radians. Scaling by S bounds the ideal angular contribution by
38*pi/180 < 38*(22/7)/180. Adding radial and rounding errors yields
a conservative Euclidean coordinate error strictly below 44 Q16
counts, hence each component error is below 44 counts. This is
an analytic bound, not a tight observed error or machine proof.
The checker independently certifies the constants with exact fractions,
then invokes the actual original C and ordinary packed numeric ABI on
the full 361-value documented integer input domain. This is purely
a finite coordinate arithmetic comparison, not a signal generation,
hardware, control, or actual kernel operational test.
