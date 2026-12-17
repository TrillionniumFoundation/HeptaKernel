# Exact balanced bits64: all-input equivalence proof

## Claim and scope

This document proves a source-level equality between two definitions of the
independent function `bits64`. The original suite is Git
`b2a2ae3f5b6d99352913ca8266d289b5ff6c0594`; the inactive candidate is Git
`81a296882e468a3fdf05de7ff3a92bc8eb958243`. Both functions accept one 64-bit
bitvector and return one 64-bit bitvector.

For every one of the 2^64 possible inputs, the new result is exactly the old
result. No assumption about the HIA implementation, SWAR intermediate values,
CPU behavior, solver result or test input is used. This is an integer argument
about the explicit bit-extraction and addition expression.

This equality is not an observed solver result and does not establish that a
previous solver rejection has been resolved. The original failure, input,
limits and outputs remain historical evidence. The new suite has not run.
The original HIA, Linux C, ABI, source qualification, numeric output reader and
integrated runner remain unchanged.

## Meaning of the original definition

For a 64-bit input x, define b_i as the unsigned integer value of the one-bit
expression extract(i,i,x), for i from0 through63. Every b_i is either0 or1.

The old definition zero-extends each b_i by63 bits and adds those 64 terms to
an initial 64-bit zero, using a left-associated chain. After j additions, the
ordinary integer prefix sum S_j satisfies 0 <= S_j <= j <=64. Consequently
each addition is below2^64 and its 64-bit modular result is the exact integer
sum. At the end, old_bits64(x) is the 64-bit encoding of

    S = b_0 + b_1 + ... + b_63.

This reasoning covers every input; it does not enumerate inputs or rely on an
SMT solver. The initial addition of zero has no effect.

## Balanced construction and widths

The new text retains exactly the same 64 individual one-bit extracts, each
exactly once. It introduces six levels of adjacent, disjoint partial sums:

| Bits covered by one node | Nodes at that level | Result width | Maximum value |
|---:|---:|---:|---:|
| 2 | 32 | 2 | 2 |
| 4 | 16 | 3 | 4 |
| 8 | 8 | 4 | 8 |
| 16 | 4 | 5 | 16 |
| 32 | 2 | 6 | 32 |
| 64 | 1 | 7 | 64 |

Each parent zero-extends each of its two children by one bit before adding
them. In SMT-LIB, equal-width bitvector addition returns that same width.
There are63 addition nodes,126 one-bit zero extensions and one final
57-bit zero extension. The final extension converts the seven-bit total to
the required 64-bit return type.

Each let level binds only names whose expressions refer to the preceding
level. Bindings within a single let do not refer to one another, so the
simultaneous-binding rule introduces no ordering dependency. Every local
name has exactly one declaration and one use. No input bit is duplicated,
dropped, masked, sign-extended or shifted.

## Inductive invariant

For k from0 through6 and j from0 through(64/2^k)-1, let C(k,j) denote the
integer sum of the input bits with indices

    j*2^k through (j+1)*2^k - 1.

At level0, C(0,j)=b_j. It is represented in one bit and lies in[0,1].
For levels k>=1, the text's node count_(2^k)_j has width k+1.

Assume both children at level k-1 represent their exact integer sums. Their
covered intervals are adjacent and disjoint, and their union is precisely the
parent's interval. Their integer values are each at most2^(k-1). Zero
extension preserves their unsigned integer values. The parent addition is
performed at width k+1 and has result at most2^k.

Because 2^k is strictly less than2^(k+1), this addition cannot wrap. It
therefore represents the exact integer sum of both child intervals:
C(k,j). Its value lies in[0,2^k], completing the induction.

At k=6,j=0, the seven-bit node is exactly C(6,0)=S, with0<=S<=64.
Zero extension by57 preserves S and gives the same 64-bit encoding returned
by the old definition. Thus new_bits64(x)=old_bits64(x) for every64-bit x.

The upper bound64 requires seven bits; using only six would be wrong for the
all-one input. The candidate explicitly uses seven. At every earlier level,
the chosen width similarly represents the inclusive maximum rather than
silently truncating that maximum.

## Independence from the implementation being checked

The reference remains a sum of individually extracted input bits. It contains
no SWAR masks, lane subtraction, repeated-one multiplier or copied HIA shift
schedule. Reassociation and narrowing of provably bounded intermediate sums
change the expression shape, not the population-count specification.
In particular, this proof does not assume `hia64(x)=bits64(x)`.

The P64 counterexample assertion remains exactly:

    (not (= (hia64 x64) (bits64 x64)))

Replacing a function by a pointwise-equal definition preserves the truth value
of every formula containing it. The full free input domain is unchanged.
No lemma is asserted as an unproved premise, no input is constrained, and no
query is removed or made vacuously true.

## Preserved query and negative-control contract

Only the complete bits64 definition is replaced. The5,094-byte prefix before
it and the5,008-byte suffix after it are byte-identical. The suffix includes
every original assertion, all18 query markers/checks and all four deliberately
wrong-function value requests. The other bit-sum definitions, all HIA formulas,
both multiplier alternatives and both32-bit split alternatives remain exact.

The existing acceptance contract still requires14 UNSAT results followed by
four SAT results with the original fixed negative-control values. The64-bit
truncation negative control still compares against a 64-bit bits64 result;
its return width and mathematically expected value are unchanged.

The original SMT timeout option remains60,000ms per check. The original plan
and runner retain a600-second solver process bound, and the reader still
rejects unknown, timeout, error, unexpected status, missing or extra output.
No timeout, memory limit, native fixture, compiler gate or process command is
changed by this source package.

## What remains to be established by execution

A balanced tree reduces addition dependency depth from64 to6 and avoids
representing small partial counts with64-bit adders. Whether that expression
shape lets the measured solver finish within its unchanged limits is an
empirical question. No speedup or passing result is claimed.

Before any future activation, the original failure stdout/stderr must be
preserved and classified, this equivalent candidate must receive independent
source review, and any runner/input binding must be frozen separately.
This package leaves those execution bindings and all actual results null.
It performs no AST parsing, fixture enumeration, SMT execution, HIA model,
original compilation, native call, CI activation or ref update.

## Original measured result now available

The original875-byte stdout is Git
`3e3ea4bf559cfb616a6dbf17a4a75bf1349e9019`, SHA256
`5c82d9e6f14df77654a7da10d39a8be9c3fe252ff32c41c0caf70388f234f4e1`.
It was fetched in full and retained without modification. In its exact18-query
sequence, P64_bit_sum returns unknown, the other13 positive queries return
unsat, and all four negative controls return sat with the original fixed
values. The original stderr is the exact empty blob.

The original reader correctly rejects this sequence. The output does not
include a reason-unknown response, so this observation alone does not identify
timeout or another resource cause. It supplies no SAT counterexample and no
UNSAT proof for P64_bit_sum. The new balanced definition remains unexecuted.
Its equal mathematics preserves the question while changing only the
expression presented to the same bounded solver.
