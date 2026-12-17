# Exhaustive 64-case refinement of GCD terminal_factor_divides

Status: SOURCE_ONLY. No statement in this document reports a solver execution or promotes the failed original stream.

## 1. Exact original statement and dependencies

The original source is ad37a440c8d1a8d4040c66a547dbe96657b8df3f (10,621 bytes). Original query13 occupies bytes [8766,9015); its complete 249-byte block is preserved in original-query13.smt2. Its 118-byte assertion is:

```smt2
(assert (and (pow2 factor) (distinct a z) (aligned a factor)
  (not (and (bvule factor a) (= (bvurem a factor) z)))))
```

The complete dependency closure of this assertion is the 64-bit variable a, the 64-bit variable factor, z, one, pow2, aligned, and the built-in Boolean/bitvector operators used above. pow2 and aligned have only their explicitly named parameters plus the constant z/one; neither captures another variable. The declarations and all definitions remain byte-for-byte unchanged in the candidate.

The relevant definitions are:

```smt2
(define-fun z () (_ BitVec 64) #x0000000000000000)
(define-fun one () (_ BitVec 64) #x0000000000000001)
(define-fun pow2 ((r (_ BitVec 64))) Bool
  (and (distinct r z) (= (bvand r (bvsub r one)) z)))
(define-fun aligned ((v (_ BitVec 64)) (r (_ BitVec 64))) Bool
  (= (bvand v (bvsub r one)) z))
```

Let A and F denote the unsigned natural-number values of a and factor, respectively. Both retain the complete interval 0 through 2^64-1. This notation is an external mathematical explanation, not a new SMT sort or a restriction of either variable.

The SMT-LIB FixedSizeBitVectors theory supplies the unsigned bit interpretation, bitwise conjunction, and nonzero-divisor unsigned remainder semantics used here: https://smt-lib.org/theories-FixedSizeBitVectors.shtml. The decomposition introduces no conversion or newer overflow operator.

## 2. The partition is exactly the original pow2 domain

If F is nonzero, let k be the index of its lowest set bit. Then 0 <= k <= 63. Subtracting one clears that bit, changes the lower zero bits to ones, and leaves every higher bit unchanged. Therefore F & (F-1) consists exactly of F's set bits above k. It equals zero if and only if there is no higher set bit; equivalently F=2^k.

Conversely, each value 2^k for k in [0,63] is nonzero and has exactly one set bit, so its conjunction with its predecessor is zero. At F=0, the explicit distinct-from-zero conjunct makes pow2 false. Hence, for every 64-bit F:

pow2(F) iff OR over k=0..63 of F=2^k.

The 64 constants are pairwise distinct, so this is also a disjoint partition. It includes k=0 and k=63. The latter is the unsigned value 9,223,372,036,854,775,808, not a negative divisor or a missing signed boundary.

The coverage query asserts the negation of this Boolean equivalence and expects UNSAT. It asks for a counterexample to either direction, rather than merely assuming coverage. The source contains each of the 64 exact sixteen-hex-digit constants once in that coverage disjunction.

## 3. Every branch is a mechanical instance of the original assertion

For each k, define Q_k(A) by replacing the four free factor tokens in the original assertion with the exact 64-bit literal for 2^k. Those four occurrences are in pow2, aligned, bvule and bvurem. No other byte in the assertion changes.

There is no binder in the original assertion. The substitutions do not affect the parameter names inside pow2 or aligned, and all definitions stay unchanged. The source-relation records every constant, every resulting assertion identity and every segment identity. Replacing the four inserted constant tokens back by factor exactly restores the original 118-byte assertion for every branch.

Let Q(A,F) be the original counterexample formula. Standard substitution gives Q_k(A)=Q(A,2^k). This relation is pointwise: it holds for each A, not just for selected test values. The unused original variables b, hi and lo remain declared with their full 64-bit domains and impose no added condition.

A satisfying assignment of Q(A,F) must satisfy pow2(F), so the partition chooses one k and the same A satisfies Q_k(A). Conversely, any satisfying assignment of a branch Q_k(A) extends to a satisfying assignment of the original formula by choosing F=2^k. Consequently:

SAT(Q) iff OR over k=0..63 of SAT(Q_k).

Thus UNSAT of all 64 branches proves UNSAT of the original counterexample formula over its entire original domain. The separate coverage query checks the factor-domain partition used by that implication. No smaller range for A, extra hypothesis, sampled input, or unproved lemma is added to a branch.

## 4. Independent arithmetic proof of each branch

Fix any k between 0 and 63, and let F=2^k. Then F-1 is exactly the mask of the lowest k bits. The original aligned condition says those k bits of A are zero. Therefore A=M*F for an integer M in [0,2^(64-k)-1].

The original distinct-a-from-zero condition excludes M=0, so M>=1. Therefore F<=A. Also A mod F=0; because F is nonzero, the original unsigned bvurem has exactly that remainder. Both inner consequent terms are true, so their conjunction is true and the original negation is false. The branch counterexample is impossible.

At k=0 the mask is zero, all nonzero 64-bit A are allowed, the lower bound is 1<=A, and remainder modulo one is zero. At k=63, alignment and A!=0 force A=2^63; the unsigned lower bound holds by equality and the remainder is zero. No signed order or C-language overflow rule is used.

This is a proof of the finite-width formula by arbitrary-k reasoning. The 64 constants enumerate factor positions, not examples of A. The theorem does not depend on a solver's performance.

## 5. Exact complete-stream relationship and continuation

The new full stream replaces exactly the old 249-byte query13 block with a 25,715-byte block containing:

1. One counterexample query for the bidirectional pow2/onehot coverage equivalence.
2. Sixty-four counterexample queries Q_k, in increasing k order.

All original bytes before offset8766 remain identical, including options, declarations, definitions, and original queries1 through12. All original bytes beginning at offset9015 remain identical: original query14, all five original negative controls, and the final exit command. The prefix has 8,766 bytes and the suffix has 1,606 bytes.

Replacing the new block by the complete original block exactly reconstructs the original 10,621-byte file. Each retained prefix and suffix pop-boundary segment also has its original identity. Every replacement query balances its own push/pop; it adds no global declaration, option, assertion or surviving assumption that could affect the continuation.

The complete candidate has 83 queries: 78 expected UNSAT and 5 expected SAT. Original query14 appears as new ordinal78; the original negative controls appear as ordinals79 through83. The preserved exit is segment84. These are expected source counts, not observations.

The logical original-query13 obligation corresponds to new ordinal13 (coverage) plus ordinals14 through77 (64 cases). Its original marker is not emitted by the candidate. No synthetic original-query13 result may be inserted into saved stdout or fed to the old reader as if the original variable-divisor query had returned.

## 6. Selection and result boundaries

This fallback remains unselected. The initially authorized 998b segmented observation still runs the original ad37 bytes and all original19 queries on one context. The fallback may be selected only after actual preserved journal/output identifies original query13 as the unresolved blocker. The original failed whole-call run and every original20-segment artifact remain immutable.

The fallback source keeps the original whole-run limits: 600 seconds, 2GiB address space, 601 CPU seconds, 64MiB per file, no core, same exact installed Z3 library/version, empty PATH and one fresh context. No limit increase or automatic retry is included. Its executable observer adaptation is not activated by this source package.

Any future result must distinguish actual coverage/case responses from the logical consequence for original query13. Success of the decomposed stream would not retroactively make the killed original stream a successful execution. It also does not make a claim about native HIA, Linux runtime state, locking or concurrent kernel execution.
