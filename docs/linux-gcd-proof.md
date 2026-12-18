# Linux gcd: unsigned LP64 source proof

## Fixed statement and evidence boundary

The candidate is src/linux_gcd.hepta.in, Git blob 9836c7fd0bf6ccd48cb4071b5365da450f847d87. It is a single closed export:

`gcd(u64, u64) -> u64`

The reference is the complete file gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:lib/math/gcd.c, blob 62efca6787aef244b769b82a28b36aa304db2104. Its declaration is in include/linux/gcd.h, blob 616e81a7f7e31d94dd809419b718b0eea1902cb7. The selected native data model is x86-64 LP64, with a 64-bit unsigned long. The pinned x86 bitsperlong header explicitly chooses 64 only under __x86_64__ and not __ILP32__.

For every A and B in [0, 2^64 - 1], the HIA source terminates and returns the mathematical greatest common divisor, with gcd(0,0) defined as 0. When exactly one input is zero, the result is the other input's complete 64-bit value.

This document is a mathematical source argument. The separately frozen QF_BV file proposes 14 UNSAT obligations and five fixed-witness SAT controls. These are expected answers, not solver observations. No HIA parser, model, original compiler, SMT solver or native code was executed while preparing this package. The public metadata prediction is not an actual ELF or compilation receipt.

## 1. Which original C branch is implemented

The original public gcd first computes r = a | b and returns r if either argument is zero. When CONFIG_CPU_NO_EFFICIENT_FFS is absent and efficient_ffs_key is enabled, it invokes the private binary_gcd helper. Otherwise it executes an even/odd loop.

The HIA preserves the complete numeric even/odd path, including its two shifts and conditional addition in every unequal round. It does not introduce a trailing-zero opcode, call __ffs, inspect a static key, or choose a CPU implementation at runtime. The argument in Section 9 shows that the original private binary_gcd path has the same result. Thus the numeric result is independent of that original dispatch choice. The package does not reproduce static-key patching, its memory observations, instruction selection, timing, compiler instrumentation, or kernel integration.

No input is narrowed to a signed range, and there is no new numeric refusal. In particular, words with bit 63 set remain ordinary positive unsigned inputs.

## 2. Zero entry and the common power of two

If A = 0 or B = 0, A | B equals the other word. If both are zero, the OR is zero. The two HIA branch blocks preserve this exact short-circuit order and full-width result.

For the remainder assume A > 0 and B > 0. Let v2(x) be the index of the least set bit of a positive integer x. Define

```
k = min(v2(A), v2(B)),       0 <= k <= 63,
r = 2^k.
```

The least set bit of A | B is at k. For every nonzero 64-bit word R, the unsigned expression R & (0 - R mod 2^64) isolates exactly that bit. Bits below k are zero; two's-complement negation leaves bit k set and complements all higher relevant bits so the AND clears them. Therefore the HIA common_bit is exactly r.

This statement includes r = 2^63. Unsigned negation of that word gives the same bit pattern; it is defined modulo 2^64. The source uses int.sub.wrap, not a checked unsigned negation that would trap on a nonzero input.

Both original inputs are multiples of r, and at least one scaled input A/r or B/r is odd. The mathematical specification can be written

```
gcd(A, B) = r * gcd(A/r, B/r).
```

All divisions in this proof are mathematical integer divisions with the stated divisibility. They are not extra HIA operations.

## 3. Initial normalization of b

While b & r is zero, b is a positive multiple of 2r. A right shift by one is exactly b/2, which remains a positive multiple of r and is strictly smaller.

If this initial b loop takes any iteration, B/r was even. The definition of k then forces A/r to be odd, and A does not change during this loop. For an odd positive u,

```
gcd(u, 2v) = gcd(u, v).
```

Every common divisor of u and 2v is odd, hence coprime to 2, and therefore also divides v. The converse is immediate. Each b shift therefore preserves the scaled GCD and the common factor r.

When the loop finishes, b/r is odd. Termination follows because b is a strictly decreasing positive integer; more specifically, only v2(B) - k trailing zeroes can be removed, at most 63. A positive multiple of r cannot reach zero before its r bit is set.

If b = r, its scaled value is one. All a values on this path are multiples of r, so the result is exactly r. The b_ready early return is therefore correct.

## 4. Main-loop invariant and normalization of a

At normalize_a, maintain:

```
a > 0, b > 0;
a and b are multiples of r;
b/r is odd;
gcd(A, B) = r * gcd(a/r, b/r).
```

The invariant holds after the initial b loop. During the a loop, a & r equal to zero means a/r is even. Dividing a by two preserves the GCD because b/r is odd. The shifted a remains positive and a multiple of r, and decreases strictly. This loop also terminates before zero.

After normalization both a/r and b/r are odd. If a = r, the scaled GCD is one and returning r is correct. If a = b, the GCD is exactly that common word and returning a is correct.

The HIA checks a = r before a = b, as the reference C does. It preserves the full u64 return, including gcd(2^63, 2^63) = 2^63 and gcd(2^64 - 1, 2^64 - 1) = 2^64 - 1.

## 5. Sorting and the exact two-shift round

Assume neither early return applies. The normalized a and b are distinct. The unsigned comparison chooses

```
H = max(a, b),      L = min(a, b),      H > L > 0.
```

The branch arms pass either (b,a,r) or (a,b,r) directly into the difference block. This implements the C swap without modifying the exported ABI or introducing a helper. Both H/r and L/r remain odd.

Let X = H/r and Y = L/r. Then X > Y > 0 and X,Y are odd. The first subtraction and shift produce

```
d = H - L = r(X - Y),
t = d/2 = r q,       q = (X - Y)/2 >= 1.
```

The low-bit test t & r is nonzero exactly when q is odd.

- If q is even, the source does not add L, and the second shift returns a' = r(q/2) = (H - L)/4.
- If q is odd, it first adds L. Since Y is odd, q + Y is even, and the second shift returns a' = r((q + Y)/2) = (H + L)/4.

The H + L in this mathematical formula is an unbounded integer, or a 65-bit sum in the independent SMT reference. It must not be evaluated as a prematurely wrapped 64-bit sum. The HIA computes (H - L)/2 + L first, which is safe as proved below.

The new b is L in both paths. This is the complete original sequence:

```
a -= b;
a >>= 1;
if (a & r)
    a += b;
a >>= 1;
```

Omitting the conditional addition is wrong. For H = 5, L = 3, r = 1, the correct next a is 2; omission would produce zero and invalidate the normalization invariant. Moving or changing either shift also changes the algorithm.

## 6. GCD preservation and arithmetic safety of the round

Subtracting a multiple of one argument does not change a GCD. Because Y is odd, removing a factor of two from the other argument also preserves it. Hence

```
gcd(X, Y)
  = gcd(X - Y, Y)
  = gcd(q, Y)
  = gcd(q + eY, Y)
  = gcd((q + eY)/2, Y),
```

where e is 1 if q is odd and 0 otherwise. The last numerator is even by construction; the preceding odd-divisor argument applies. Multiplying the final equality by r proves the main invariant for (a',L).

There is no machine underflow in H - L because sorting established H > L. Its result is a positive even multiple of r, so its first shift is exact and t > 0.

The potential addition is also in range:

```
t + L = (H - L)/2 + L = (H + L)/2 < H <= 2^64 - 1.
```

The strict inequality follows from L < H. The integer H + L may require 65 bits, but the actual t + L does not. Thus the executed int.add.wrap agrees with ordinary unsigned integer addition without wrap on every reachable state.

The value before the second shift is a positive even multiple of r. If q is even, q >= 2. If q is odd, q + Y >= 2. Therefore a' is positive and divisible by r. Since L/r is odd, the least set bit of a' | L remains r.

This handles the high-bit domain with no signed-overflow condition and no -fwrapv assumption. All arithmetic operands in the original function are unsigned long. The only intentional modular operation is the initial unsigned negation used to isolate r.

## 7. Termination of the complete function

The two normalization loops terminate as described above. For each unequal main round, the new first word satisfies

```
0 < a' <= (H + L)/4 < H,
```

and the new second word is L. Consequently the natural-number measure a+b strictly decreases across every full unequal round, even when a and b were swapped first:

```
a' + L < H + L = a + b.
```

The measure is evaluated as a natural integer, not a wrapping u64 addition. It is initially below 2^65 and is always positive. There cannot be infinitely many unequal rounds. Any a normalization between rounds can only decrease the measure further.

Eventually an early return is reached. Sections 3 and 4 prove every such return equals gcd(A,B). This proves total termination and correctness for every pair of 64-bit inputs. No runtime loop counter, reduced input range, new admission condition, or guessed iteration cutoff is added to the HIA.

Every HIA right-shift count is the constant u64 one, strictly below 64. Thus the declared trap effect is required by the unchanged language, but no legal input takes a checked-shift trap. There are no calls, recursion, memory operations, aliases, allocation, or external helper dependencies.

## 8. Source-level CFG and ABI

The 15 blocks are start, check_right, isolate, normalize_b, shift_b, b_ready, normalize_a, shift_a, a_ready, equal_test, order, difference, adjust, shift_tail and result.

There are 31 typed instructions (22 u64 and nine bool), nine conditional branches, five jumps and one return. The function has two u64 formal inputs, a single u64 result, no imports and no source calls. These are literal source observations and mathematical type accounting, not a parser or original-compiler receipt.

Each block uses only its own parameters and instructions. All non-entry parameter names are distinct. Branch arms carry the complete (a,b,r) state where required, and the shared result block receives exactly one u64. No jump targets the entry block. The maximum block edge arity is three. The two public scalar arguments consume two of the original six allowed machine argument words.

The original type encoding is u64=1. effects(trap) encodes as 8, from the retained effects/generator/metadata writer chain; it is not read's bit2. The link-views contract remains1. With scalar-only arguments this introduces no borrowed-view or disjointness premise.

The predicted metadata is a 32-byte HIALVW01 header and one320-byte export record, 352 bytes total. The record has kind2, name gcd, arity2, result1, parameter codes[1,1], effect8, symbol index2, metadata calls0 and contract1. Remaining argument/name slots are zero.

The original SysV exporter still adds one internal wrapper-to-body CALL. Zero HIA calls and zero external relocations do not imply zero CALL instructions in future machine text. Predicted metadata and ELF shape remain separate from actual original compilation and native ABI validation.

No existing graph, effect allowlist, original compiler, backend, lock or validator is changed. A scalar component with effect8 is not silently inserted into an existing graph that accepts different effect masks.

## 9. Equivalence to the original efficient-ffs branch

For a positive word v, the pinned x86 __ffs and generic___ffs source identify v2(v), the zero-based least set-bit index. Both explicitly exclude zero. In the original binary_gcd, the caller's zero guard ensures positive initial arguments. After each unequal subtraction the larger normalized argument minus the smaller is positive, so a later __ffs still receives a nonzero word.

Let r0 = 2^min(v2(A),v2(B)). After removing every factor of two from B, b is odd. Removing factors of two from a when b is odd preserves their odd GCD. The invariant is

```
gcd(A,B) = r0 * gcd(a,b),
```

where a may be even before its normalization and b is odd. It holds initially because the odd common factor of the original A,B is unchanged by removing their powers of two.

If normalized b or a becomes one, the result is r0, exactly the original (A|B) & -(A|B). If normalized a=b, the result is a*r0, exactly a << __ffs(A|B). This product divides both original positive inputs and hence is at most their minimum, so the shift cannot discard a significant bit. Its count lies in0..63.

Otherwise sorting and positive subtraction preserve the GCD and reduce the positive sum measure. Further normalization removes powers of two without changing the odd GCD. The same decreasing-measure reasoning proves termination and the same mathematical result.

This proves a numeric equivalence of both original algorithms. It does not qualify the runtime static-key read, actual CPU bit-scan instruction, kernel configuration selection, ILP32 ABI or performance. The HIA deliberately implements the original loop-normalization path only.

## 10. Proposed SMT obligations and their limits

The QF_BV source contains 14 counterexample queries, each expected UNSAT:

1. Isolating the low bit equals an independent64-position first-set-bit table, including zero.
2. The isolated bit of two nonzero inputs has the common alignment and minimum-bit properties.
3. Logical shift by one equals unsigned division by two.
4. A required normalization shift preserves positivity/alignment and strictly decreases its word.
5. That shift preserves the common factor when the other word is normalized.
6. Unsigned sorting preserves the pair, normalization and the65-bit sum.
7. The ordered subtraction is positive, even relative to r, and has no underflow.
8. The first half is positive/aligned and exactly reconstructs its delta when doubled.
9. The possible addition to L cannot overflow and stays below H.
10. The adjusted word is positive, aligned and even relative to r.
11. The second half is positive, preserves the common factor and strictly decreases the65-bit rank.
12. The HIA word round equals an independently widened (H+L)/4 or (H-L)/4 formula.
13. A positive aligned word is divisible by its power-of-two factor, covering the factor early return.
14. The zero case returns the complete other word.

The file does not encode a newly invented HIA interpreter and does not unroll an arbitrary number of iterations. GCD-preservation and well-founded termination are the integer arguments in Sections3–7; local SMT results, if later obtained, support their word-arithmetic premises rather than replacing the induction.

Five known-wrong alternatives have fixed SAT witnesses: AND instead of OR on zero entry; omitted least-bit isolation; omitted conditional addition at(5,3); signed instead of unsigned ordering across bit63; and a second shift by two at(9,3). These controls never modify the frozen HIA or original compiler.

A future solver run must bind the exact input and measured tool identity, preserve all stdout/stderr/argv/status, and require all19 named responses in order. unknown, timeout, error, missing/reordered responses or a wrong expected status fail. No successful result is asserted by this source package.

## 11. Observed executable qualification and remaining limits

The unchanged original 43-file ordinary 58c compiler completed two calls on this standalone source and produced identical 3,888-byte objects, with empty stderr. The retained canonical data review verifies the single export, complete 352-byte metadata, effect 8, contract 1, 2,803-byte text and absence of external relocations. The planned complete 37-member original-scene archive was interrupted and remains NOT_COMPLETED; its report, terminal, object/Base64 and canonical report are preserved separately.

The same object was later restored as data into a new execution directory without recompilation. ROOT completed one approved GCC build and one native run. All 244,588 returned results matched both the complete pinned numeric fallback and the independent remainder-based Euclidean oracle. The 65,536 small-domain pairs additionally passed exhaustive common-divisor enumeration. The Fibonacci cohort reached 92 Euclidean divisions. Complete stdout equality includes the fingerprint fb3719dfd470d474.

The frozen saved-byte method proves equality of the entire linked HIA text and metadata for that observed native image. All original baseline input files and tool/helper identities passed the post-run data check, and a complete delta archive retains the new outputs. The actual report, original terminal and linked review are under validation/linux-gcd-native-8180; the ABI specification binds their exact identities.

The fixture selects CONFIG_CPU_NO_EFFICIENT_FFS and the pinned numeric fallback. The efficient-ffs/static-key branch remains unexecuted. No new SMT result, ILP32 result, actual kernel/IRQ-stack proof or live guest qualification is claimed. These finite observations do not replace the all-input mathematical argument in Sections 3–9 or prove the compiler. The recovered data copies do not repair the historical original-scene archive gap.
