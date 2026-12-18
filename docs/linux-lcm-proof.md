# Linux LCM: full unsigned-64 source argument

## Fixed source and boundary

The two new exports are `lcm(u64,u64)->u64` and
`lcm_not_zero(u64,u64)->u64`. The public Linux implementation and declarations
are the complete `lib/math/lcm.c` and `include/linux/lcm.h` files at
`gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The selected data model is x86-64 LP64: unsigned long has exactly64 value bits.

This is a source-level argument. No candidate parser, compiler, HIA interpreter,
original C reference, solver or native entry was executed for this package.
The finite BigInt computation builds expected test data; it is not evidence
that the HIA or a future object produced those values.

## Reused GCD body

The private function `linux_lcm_gcd` has exactly the existing complete
`gcd` function body from blob9836c7fd0bf6ccd48cb4071b5365da450f847d87.
Only its declaration name changes. The whole-source forward and inverse
relation retains every byte of its fifteen blocks, including both shifts and
the conditional addition in an unequal round.

The existing proof3b1eb32ee7537014a15ac82b046c0780009047b0 and independent
static review09d9fac8977c3d72d60f1b9195a65e3cd5d05f10 are retained as source
evidence. They establish this exact fallback's total numeric GCD, including
zero and bit63, without claiming a native observation.

Its key invariant for positive inputs is a,b>0, fixed common factor
r=2^min(v2(A),v2(B)), both a,b multiples ofr, b/r odd, and preservation of
the original mathematical GCD. Normalization shifts divide an even operand
against an odd partner. The unequal round sorts H>L>0 and computes
(H-L)/4 or (H+L)/4 through the original safe sequence
(H-L)/2, optional addition ofL, then division by2. The actual addition
(H-L)/2+L is belowH and cannot wrap. Positivity and the GCD are preserved;
the natural-number measure a+b strictly decreases across each unequal
round. Early returns are the exact GCD. All checked shifts have count1.

Consequently, for positive A,B the helper returns a positive g that divides
both operands and satisfies g<=min(A,B). The new caller does not rely on a
guessed iteration limit, signed range, external provider or unqualified import.

## lcm

The original C guards `a && b` before evaluating the division. The HIA
first checks left==0, then right==0, and returns the full-width zero before
calling the helper in either case. Zero operands therefore cannot cause a
division byzero.

On the remaining path let g=gcd(A,B). The copied helper returns exactlyg.
Since g>0, unsigned `int.div.checked(A,g)` cannot take a division-byzero
trap. Since g dividesA, the quotient q=A/g is exact, positive and at mostA.
The next instruction is `int.mul.wrap(q,B)`, in precisely the original order.

Write A=g*x and B=g*y with gcd(x,y)=1. A positive common multiple ofA andB
must be a multiple ofg*x*y, and g*x*y is itself a common multiple. The exact
mathematical LCM is therefore (A/g)*B. The C multiplication of unsigned long
is defined modulo2^64, and the HIA wrap multiplication returns those same
low64 bits. Overflow is accepted with that result. Saturation, zero-on-overflow,
or first multiplying A*B in64 bits would change the contract.

For example, A=2 and B=2^63+1 have mathematical LCM2^64+2 and wrapped
result2. Conversely A=2 and B=2^63 have result2^63; premature wrapped
multiplication before division would incorrectly producezero.

## lcm_not_zero and the apparently wider fallback

The original body first calls lcm. If that value is nonzero it returns it.
Otherwise it evaluates the GNU expression `b ?: a`, selectingb whenb is
nonzero and selectinga otherwise. The HIA preserves both conditions and
their exact argument order.

For nonzero A,B, the 2-adic valuation of their mathematical LCM is

    v2(LCM(A,B)) = max(v2(A),v2(B)) <= 63.

The exact LCM is therefore not divisible by2^64. Taking its low64 bits cannot
producezero, even when the mathematical result exceeds the unsigned word.
This is a general arithmetic property, not an assumption inferred from the
finite tests. There is no reachable nonzero-input case in which this LCM
wraps exactly tozero.

It follows that the fallback is reached precisely when an operand iszero.
Thus both-zero returnszero, exactly-one-zero returns the other whole word,
and two positive operands return the wrapped LCM. The independent fixture's
oracle uses these zero-input cases directly, while the retained original
reference and HIA keep the original lcm-result test.

## Control flow, effects and ABI

Both public arguments and results are full u64 scalars. Each public call
uses two machine argument words, below the existing six-word scalar gate.
There is no memory access, buffer, borrow, mutable loan, pointer arithmetic,
allocation, aliasing condition or disjointness premise.

The call graph is lcm_not_zero -> lcm -> linux_lcm_gcd. It is acyclic.
The helper terminates by the existing mathematical argument, and the new
functions have no loops. The only new checked operation is the division
whose positive denominator was just established. The source retains
effects(trap), mask8, as required by the original operation system; this
does not assert that a compiler has proved or executed the all-input argument.

The complete source has3 functions,22 blocks,43 typed instructions
(30u64 and13bool),13 conditional branches,5 jumps and4 returns. It contains
two internal source-call sites and zero imports. Block operands are supplied
by that block's parameters or preceding instructions. There is no jump to
an entry block, recursion, or hidden third public export.

The ABI predicts two HIALVW01 export records, parameter codes[1,1], result1,
effects8, contract1, no external calls, and all672 metadata bytes in the
retained hexadecimal file. These are predictions. Actual object identity,
text, metadata and C ABI behavior remain null until separate original
observations are retained.

## Finite fixture

The future C fixture makes exactly244402 candidate export calls over122201
ordered pairs on its successful path. Its three references are numerically
different: the fixed original Linux fallback bodies; Euclid's remainder GCD
with an exact unsigned128 product evaluated before division; and a small-domain
search for the first common positive multiple.

The independent controller enumerated the expected values and case counts.
It found21608 exact mathematical LCM values above2^64-1,890 pairs with a
zero operand, and2 both-zero pairs. Every positive-input wrapped result
remained nonzero. It also found concrete distinguishing witnesses for seven
incorrect arithmetic formulas. None of those calculations calls or interprets
the HIA or C sources.

These finite observations of expected arithmetic complement the source
argument. They do not establish an original compiler result, native PASS,
kernel ABI beyond this LP64 profile, static-key dispatch, or full Linux
replacement. The original CPU/static-key GCD dispatch is represented only
through its proven numeric equality to the copied fallback.
