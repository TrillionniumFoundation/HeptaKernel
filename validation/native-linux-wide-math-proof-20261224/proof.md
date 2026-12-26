# Ordinary wide arithmetic value proof

This proof describes the exact numerical operations in the v15 HIA
sources. It is a mathematical proof of the specified word arithmetic
and loop invariant, not a machine-code formal verifier, a proof of
compiler correctness, or a kernel integration claim. The separately
qualified exact ELF and original-C fixtures remain independent evidence.

## Two-limb product plus a word

Let B = 2^32 and W = B² = 2^64. All three inputs a, b, c are
integers in [0,W). Decompose a = a1 B + a0 and b = b1 B + b0,
with all four limbs in [0,B). Use p0 = a0 b0, p1 = a0 b1,
p2 = a1 b0, p3 = a1 b1. Each pi is at most (B−1)² < W, so
every limb multiplication in the HIA source is exact in a u64.

Write pi = qi B + ri, 0 ≤ ri < B. Expanding the product gives

    a b = r0 + B (q0 + r1 + r2) + W (p3 + q1 + q2).

Put m = q0 + r1 + r2. Since q0 ≤ B−2 and both residues are
at most B−1, m ≤ 3B−4 < W. Thus both additions computing m
are exact in a word. The high word is exactly

    H = p3 + q1 + q2 + floor(m / B),

and the low word is (r0 + B (m mod B)). H is floor(ab/W).
Since ab ≤ (W−1)², H ≤ W−2. Its nonnegative partial sums
cannot exceed H, so the high-word additions are also exact.

Let L = ab mod W, A = (L+c) mod W. Since L+c lies in [0,2W−2],
A<L iff a carry occurs. Consequently the final high word
is H + 1[A<L] and the low word is A. There is no overflow
of the high word: ab+c ≤ (W−1)²+(W−1) = W(W−1).
The source's low word multiply/add is modular by construction.

## Restoration division with a 65-bit temporary

For an arbitrary 128-bit integer N = H W + L, with 0≤H,L<W,
and a nonzero u64 divisor d, floor(N/d) < W is equivalent to
N < dW, which is equivalent to H < d. Thus the typed fit
predicate is exact, including the case where a legitimate quotient
equals W−1. The generic return sentinel W−1 for overflow is not
distinguishable from that valid value unless the fit predicate is
also consulted. Division by zero remains the source trap/refusal
domain, not a numerical result.

For the fit case, process the 64 bits of L from most significant
to least significant. Before a step, the already processed prefix
P satisfies P = q d + r, 0 ≤ r < d. Initially P=H, q=0, r=H.
For the next bit e in {0,1}, the new prefix is 2P+e. Set
z = 2r+e, so 0 ≤ z < 2d. The next quotient bit is exactly
k=1[z≥d], with new remainder z−kd in [0,d). Therefore

    2P+e = (2q+k)d + (z−kd).

The HIA word temporary stores z mod W. Its carry predicate is
the old top bit of r, equivalent to z≥W. If carry is clear,
comparison of the word temporary with d is ordinary z≥d.
If carry is set, z≥W>d and reduction is required. The modular
subtraction (z mod W−d) mod W is exactly z−d because
0≤z−d<d<W. This covers the high carry branch without dropping
the needed 65th bit. The quotient formed after j steps has at
most j bits, so the shift and inserted bit cannot lose a bit
before the 64th iteration. Induction gives P=N at the last
step and the exact quotient. The H=0 fast route is directly
the ordinary one-word division on the same defined divisor.

## Low word after a wide right shift

For 0<s<64, floor(N/2^s) mod W is exactly

    (L >> s) | ((H << (64−s)) mod W),

because the left contribution occupies only the upper s bits
and the right contribution occupies the lower 64−s bits. For
s=0 it is L; for 64≤s<128 it is H>>(s−64). These are the
checked-shift source's defined cases. No equivalence is claimed
for s≥128: that source takes a checked shift out of range.
Original generic C fallback shift mappings are separately
defined by their own C profile receipts.

## Original generic32 xprod64 bias

The original default `__arch_xprod_64(m,n,bias)` source returns
the high word of m n + b m, with b in {0,1}. The HIA alias passes
m or zero as the third input to the proven wide product.

For the original C special no-overflow branch, let S=m0+m1
and assume the original constant predicate S<B. With the above
limbs and n0,n1<B, the first expression
x=m0 n0+b(m1 B+m0) ≤ B S < W. After division by B, it is
at most S. Adding cross terms gives at most
S+S(B−1)=SB<W. The final quotient by B plus m1 n1
is at most (B−1)+(B−1)²<W. Thus none of its intermediate
word additions overflows.

For the general branch the first x=m0 n0+b m0 ≤ (B−1)B<W.
Then y=m0 n1+floor(x/B)+b m1 ≤ (B−1)²+2(B−1)=W−1.
The next x=m1 n1+floor(y/B) ≤ W−B; the next
y=m1 n0+(y mod B) ≤ W−B. The final addition of floor(y/B)
is at most W−1. Expanding the same limb polynomial, with
the bias contributions to the low and middle limbs, shows
both branches return floor((m n+b m)/W).

The executable accompanying the algebra checks the exact source
pins, reduced-word exhaustive invariants (not a substitute for
the above all-width proof), compiled actual pack boundary values,
and arithmetic-formula mutation witnesses.
