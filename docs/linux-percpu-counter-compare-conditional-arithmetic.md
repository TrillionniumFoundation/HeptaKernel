# COMPARE arithmetic: conditional all-domain proof and verification inputs

The frozen COMPARE HIA has the same numeric decisions as the specified Linux comparison expressions **for every input bit pattern**, provided the C target supplies the signed wrapping semantics and ABI stated below. This includes overflowing subtraction and the minimum signed value. In particular, the wrapped absolute value of the minimum signed value remains negative. The frozen HIA compares it in signed order and therefore requests the precise-sum route.

This is a conditional mathematical derivation and an immutable set of verification inputs. No SMT parser, solver, C compiler, C fixture, HIA model, HIA compiler, emitted HIA object, provider, or guest was executed while preparing it. There is no observed UNSAT result. The historical source, ABI, model and compiler qualification fields that leave target-C overflow and minimum negation open remain unchanged.

## 1. Frozen objects and the claim

The HIA source is blob `98ed4ffda574db32ef7db56fb673da158de340f7`, 9,517 bytes. Its ABI is `b7ca0f5169ef55c31980195b1c1b729415f45bce`. The source relation `0d5fc98515bafbdef6d73b84b42d5a62df5f870b` and configuration map `02be3657ee89c693091f4635bb062144b58913af` remain original inputs.

The Linux reference is `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its SMP comparison first reads a rough count, tests the strict absolute-difference threshold, and either returns a rough signed comparison or calls the raw precise sum before comparing. The UP comparison directly compares the captured count with rhs. The exact original C, headers, Makefile and macro are retained in the input catalog. [1]

| Projection | Existing input | Existing output | Numeric meaning |
|---|---:|---:|---|
| Plan snapshot | 32 bytes | 16 bytes | route64 followed by result64 |
| Exact snapshot | 16 bytes | 8 bytes | signed comparison encoded in 64 bits |
| Bad shape | Existing length contract fails | No output store | u32 status 1 |
| Accepted shape | All numeric patterns accepted | Complete output | u32 status 0 |

On plan route 0, result is the full-width encoding of +1 or -1. On route 1, result is zero only as an unused placeholder. It cannot be consumed as equality. The exact entry is suitable for a subsequently captured raw precise sum or for the UP projection. Selecting the entry and supplying authentic observations remain caller obligations.

The all-domain theorem concerns the arithmetic on captured inputs and the source-level route/result pair. It does not prove that rough-count heuristics are safe for arbitrary invented live counter states, that an actual precise sum has been performed, or that the original compiler lowers every primitive correctly. Those are distinct obligations.

## 2. Premises that cannot be silently omitted

Let \(W=2^{64}\), \(H=2^{63}\), and \(L=2^{32}\).

The C ABI premise gives count and rhs a two's-complement signed 64-bit representation with range \([-H,H-1]\). Signed int and unsigned int have 32-bit representations and equal integer rank. Their ranges are \([-2^{31},2^{31}-1]\) and \([0,L-1]\). The signed 64-bit type has higher rank and can represent every unsigned 32-bit value.

The target arithmetic premise explicitly defines both signed 64-bit subtraction and signed unary negation modulo \(W\), including their normally exceptional cases. This is an extension premise about the selected compiler and its effective options. It is not a claim about unextended ISO C.

The pinned Makefile contains `KBUILD_CFLAGS += -fno-strict-overflow`. GCC 15.3 documents the negated option's implication of wrapping options, and documents how active trapping and wrapping options can override one another. Its wrapping description covers signed addition, subtraction and multiplication. Clang's current option reference describes two's-complement overflow under `-fwrapv`; that rolling page does not identify a particular installed compiler. [2] The macro's minimum-value unary negation therefore remains an explicit conformance probe and target premise, rather than being declared qualified from the Makefile line alone.

The actual compiler binary, target ABI, preprocessing, complete effective option order, link-time transformations and instrumentation must support that premise. An effective overflow trap, sanitizer path, or later contradictory option can invalidate the intended execution contract. No such actual build has been qualified by this package.

The HIA premise is the existing unsigned u64/u32 wrapping arithmetic and comparison semantics. The fixed scalar/generator inputs are preserved as provenance; they are not loaded or modified here. The source uses only the previously accepted operations and the original 2,403-byte word helpers.

Finally, both sides must receive the same captured bits. Exact buffer lengths, stable input, exclusive output and disjoint input/output/caller-stack ownership remain the existing contract. Reading all input words before writing is not permission to widen that alias contract. Actual CPU state, configuration, locks, READ_ONCE behavior, atomicity and snapshot authority are not supplied by a mathematical bit pattern.

## 3. Signed order as an unsigned order

For a 64-bit word \(u\), let \(U(u)\) be its unsigned value and define signed decoding

\[
S(u)=
\begin{cases}
U(u), & U(u)<H,\\
U(u)-W, & U(u)\ge H.
\end{cases}
\]

Define \(J(u)=U(u\mathbin{\mathrm{xor}}H)\). Toggling the high bit gives

\[
J(u)=S(u)+H.
\]

There are two exhaustive cases. If the high bit is zero, XOR adds \(H\), giving \(U(u)+H=S(u)+H\). If it is one, XOR subtracts \(H\), giving \(U(u)-H=U(u)-W+H=S(u)+H\).

Since adding the same integer preserves order, for every pair of words \(u,v\),

\[
S(u)<S(v)
\iff J(u)<J(v).
\]

The greater-than form follows by exchanging operands. Equality is preserved because XOR is a bijection. This argument covers both signed endpoints and pairs with opposite signs; it does not assume a representable signed difference.

The frozen HIA applies this transformation to the original count and rhs for its rough result and its exact result. Its test `ordered_rhs < ordered_count` therefore means the original signed count is greater than rhs. The exact entry's next test is the opposite strict comparison; only the remaining case returns zero.

This also explains why the sign of a wrapped difference must not be used to choose the final rough result. Signed subtraction can wrap, but the original C returns according to `count > rhs`. The HIA compares the original operands, preserving that behavior.

## 4. The 32-bit threshold is a nonnegative signed64 value

Let \(b\) and \(n\) be the complete captured batch and CPU words. Define \(b_{32}=U(b)\bmod L\) and \(n_{32}=U(n)\bmod L\).

In the fixed C profile, batch is signed int and `num_online_cpus()` returns unsigned int. The latter is an unsigned-int function when NR_CPUS exceeds one and the unsigned literal 1U in the one-CPU case. [1] The ordinary arithmetic conversion rules make the product unsigned int. Converting a negative signed batch to that unsigned type preserves its low 32-bit residue.

The threshold is therefore

\[
T=(b_{32}n_{32})\bmod L,\qquad 0\le T<L.
\]

This is a 32-bit multiplication before widening. C's later comparison against the signed 64-bit absolute-value expression converts \(T\) to signed64 without changing it, because every unsigned32 value is representable there. These integer-conversion and unsigned-modulo rules are standard C rules; the separate wrapping premise is needed for the signed64 operations, not for this product. [3]

The HIA casts both captured words to u32, multiplies at u32 width, then zero-extends. Thus its threshold bits equal the C threshold bits for every batch and CPU word. High 32 bits cannot affect either projection. This mathematical statement does not authenticate those low bits as a live batch or CPU count.

Widening both operands before multiplying would change the program. For example, batch residue `ffffffff` and CPU residue 2 give the correct u32 threshold 4,294,967,294. A widened multiplication instead gives 8,589,934,590. The negative controls retain this distinction.

## 5. Wrapped subtraction and the original absolute-value macro

Let

\[
d=(U(c)-U(r))\bmod W
\]

be the difference word. Under the target wrapping premise, the C expression `count - rhs` has exactly those bits. The HIA `int.sub.wrap` produces the same word.

The pinned Linux macro chooses the signed type corresponding to its operand and evaluates a signed temporary with the conditional expression `__x < 0 ? -__x : __x`. This is the original macro, not the standard library's int-only absolute-value function. The complete 597-byte macro fragment is reproduced unchanged in the optional C fixture. [1]

Its wrapped magnitude word is

\[
A(d)=
\begin{cases}
d, & U(d)<H,\\
(-U(d))\bmod W, & U(d)\ge H.
\end{cases}
\]

The HIA first tests unsigned `difference >= H`. That is exactly the signed-negativity test. On that branch it computes `0 - difference` modulo \(W\); otherwise it keeps the word. Therefore the C and HIA magnitude words are identical for every input pair.

If \(S(d)\ne-H\), signed decoding of \(A(d)\) is the usual nonnegative magnitude. If \(d=H\), modular negation gives

\[
(0-H)\bmod W=H,
\]

so \(S(A(d))=-H\). No positive signed64 representation of \(H\) exists. The theorem does not replace that negative value with an unbounded mathematical absolute value or with an unsigned magnitude.

This is the central minimum-value case. It also covers subtraction that overflows before the macro is applied. The proof follows the modular C-extension program; it does not assert that the unbounded mathematical distance between count and rhs was computed.

## 6. The strict threshold agrees everywhere

The C predicate is

\[
F_C(c,r,b,n)\equiv S(A(d))>T.
\]

The HIA transforms both operands and uses the unsigned strict comparison

\[
F_H(c,r,b,n)\equiv J(T)<J(A(d)).
\]

The product is already a representable nonnegative signed64 value, and the order lemma applies to every magnitude bit pattern. Thus \(F_C=F_H\) for all four captured words.

For the minimum case, \(A(d)=H\), so \(J(A(d))=0\). Meanwhile \(0\le T<L\), and \(J(T)=H+T\ge H\). Consequently `J(T) < 0` is false. Both sides take the precise route for every possible batch/CPU product. An unsigned comparison of the untransformed magnitude would be wrong.

Two other boundaries follow without sampling:

- If count equals rhs, then \(d=0\), magnitude is zero, and \(T\ge0\). The rough branch is impossible, including when \(T=0\).
- If magnitude equals the threshold, both transformed words are equal. The strict comparison is false. A greater-than-or-equal implementation would change the route.

Neither boundary introduces a new status code or numeric refusal. They select the existing precise route.

## 7. Complete plan and exact outputs

When the common predicate is true, the original C rough branch returns +1 if signed count exceeds rhs and -1 otherwise. The HIA rough branch performs the same signed comparison through XOR order. It writes route 0 and the same full 64-bit result encoding. Equal operands cannot reach this branch by the preceding boundary proof.

When the predicate is false, the HIA writes route 1 and zero. This pair is the intentionally separated source-level representation of the original C's need for a precise sum. It is not the original final C return value.

For any separately supplied raw signed precise sum \(p\), define the C continuation as the signed comparison of \(p\) and the original rhs. The exact HIA entry computes that same comparison by the order lemma. Therefore the composition

\[
\text{rough result if fast, otherwise exact}(p,r)
\]

agrees on both sides for every \(p\), provided it is the same authentic raw observation. This conditional composition does not obtain \(p\), perform locking, preserve a live rhs on a real call path, or justify replacing raw sum with a positive-clamped sum.

The exact entry also matches the UP signed comparison directly. It needs no batch, CPU count, subtraction, product or absolute value. Its equality and both endpoints are covered independently by the exact-comparison query.

## 8. Source-to-formula correspondence

The numeric correspondence is explicit and manually reviewable:

| Frozen source role | C bit-vector definition | HIA bit-vector definition |
|---|---|---|
| low32 product | zero-extended 32-bit product | u32 product concatenated with 32 zero bits |
| signed difference | BV64 subtraction under the target premise | BV64 wrapping subtraction |
| magnitude sign | signed comparison with zero | unsigned comparison with \(H\) |
| negative magnitude arm | bit-vector unary negation | BV64 subtraction from zero |
| threshold | signed greater-than | unsigned less-than after XOR on both operands |
| rough result | signed count greater-than rhs | XOR-order rhs less-than count |
| exact result | signed greater/less/equal | the corresponding two XOR-order tests |
| plan output | concatenated route64/result64 | the same two ordered output words |

The original helpers reconstruct each little-endian word from eight bytes and publish each word as eight bytes. Plan captures all four words before its publication block; exact captures both. For accepted shapes the arithmetic values in the formulas are exactly those words. Bad shapes return before a content load or store. These are existing source relationships, not a new executable HIA validator.

The arithmetic SMT inputs do not model buffer loans, memory races, machine stack behavior, native code generation or actual task/CPU authority. Those facts remain premises or separate qualification stages.

## 9. Executable SMT inputs, with no solver result yet

`queries/equivalence.smt2` contains thirteen separately scoped counterexample assertions under QF_BV. Declared words are free bit-vector constants; each assertion asks whether a counterexample exists. Each query has a push/assert/check-sat/pop scope and there are no global assertions restricting the domain. The expected absence of a counterexample would establish the corresponding universal formula. The scripts use the standard fixed-size bit-vector operators and signed/unsigned order definitions. [4]

| Query | Property | Expected answer, not observed |
|---|---|---|
| Q01 | signed order equals unsigned XOR order | unsat |
| Q02 | signed negativity equals unsigned high-bit test | unsat |
| Q03 | both wrapped magnitude definitions agree | unsat |
| Q04 | low32 product and zero extension agree | unsat |
| Q05 | strict threshold agrees | unsat |
| Q06 | complete 128-bit route/result pair agrees | unsat |
| Q07 | exact signed comparison agrees | unsat |
| Q08 | every minimum-difference case is slow | unsat |
| Q09 | equal rough operands are slow | unsat |
| Q10 | threshold equality is slow | unsat |
| Q11 | a fast result is nonzero and has unequal operands | unsat |
| Q12 | batch/CPU high32 changes are irrelevant | unsat |
| Q13 | conditional raw-precise-sum composition agrees | unsat |

`queries/negative-controls.smt2` contains four separate diagnostic queries expected to be satisfiable: unsigned treatment of wrapped MIN, multiplication at 64 bits, a nonstrict threshold, and unsigned ordering without XOR. Each has an explicit authored witness. These controls test whether the verification setup can distinguish the particular incorrect translations. They are not samples used to infer the all-domain theorem.

No `:status unsat` annotation or fabricated solver transcript is supplied. Every observed answer and solver identity in the query manifest is null. A later result must preserve all thirteen named UNSAT answers and four named SAT answers in order, process exits and raw streams. Unknown, error, missing labels, truncation or timeout cannot qualify the suite. The scripts avoid asking for a model after an UNSAT answer.

## 10. Optional finite C compiler conformance fixture

`fixtures/compare-wrap-conformance.c` is a separate ordinary C input, never a new kernel or HIA harness. It includes the unchanged Linux abs macro, a C side that retains actual signed subtraction and that macro, and a second side written with unsigned operations matching the frozen HIA expressions.

The C side deliberately does not substitute an unsigned workaround for the potentially overflowing signed operations. This lets a later exact compiler/flag qualification probe whether its generated code follows the stated extension premise.

The fixture checks the ABI widths and ranges at compile time and the relevant minimum-bit representations before its finite cases. It has eighteen explicit diagnostic inputs spanning subtraction wrap, MIN negation, strict equality, u32 multiplication wrap, negative batch, high32 irrelevance, negative rough results, and the need for an unclamped precise sum. It retains all seven intermediate/result fields on both sides in its printed rows. The expected route/result/composed fields are authored values, not prior observations.

Volatile ordinary reads and noinline functions discourage complete constant folding of the table. They do not stand for kernel READ_ONCE, CPU synchronization or authority. The copied words have no relationship to a live counter unless a separate caller establishes one.

A later zero exit with eighteen matching rows is only `FINITE_COMPILER_CONFORMANCE_ONLY`. It does not prove universal generated-code equivalence, execute the frozen HIA, or qualify an unobserved production kernel compiler. The all-domain claim remains the stated mathematical theorem and, when actually run, the separate symbolic result under its premises.

## 11. Controlled future execution and retained boundaries

The execution plan remains inactive. Exact solver binaries, compiler binaries, versions, dynamic dependencies, targets and ordered flags are null until a separately reviewed binding exists. The root alone decides whether to activate an independent bounded verification job. It must not overlap or repurpose the existing HIA compiler workflow.

A solver run must retain original input, full stdout/stderr, exit/timeout and tool identity for both suites. A C run must additionally retain the original compiler command, preprocessed source, effective options, assembly or disassembly, object/executable identities and every fixture output. The proposed optimization levels are O0 and O2; these are an unexecuted plan, not evidence about any actual compiler. GCC and Clang require their own exact records rather than an assumed interchangeable option contract.

Any failure remains part of the record. There is no silent rerun with altered flags, no deletion of stderr and no promotion of an earlier partial result. A SAT counterexample in the equivalence suite or a failed C probe stops qualification and triggers a separately recorded investigation.

Even successful future symbolic and finite C checks would leave actual capture order, batch/CPU authentication, task lifetime, raw precise-sum production, native HIA lowering, stack bounds and integrated runtime behavior to their existing gates. Historical FALSE/OPEN fields must not be edited into TRUE. A new qualification may reference new exact evidence with its actual scope.

## References

[1] Linux source at immutable commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
[lib/percpu_counter.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/percpu_counter.c),
[include/linux/percpu_counter.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/percpu_counter.h),
[include/linux/math.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h),
[include/linux/cpumask.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/cpumask.h),
[Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile).
The input catalog records complete byte/hash identities, including the original macro fragment.

[2] [GCC 15.3 Code Generation Options](https://gcc.gnu.org/onlinedocs/gcc-15.3.0/gcc/Code-Gen-Options.html) and [Clang command-line reference](https://clang.llvm.org/docs/ClangCommandLineReference.html). Retrieved as primary documentation on 2026-12-16; no compiler identity is inferred from those pages.

[3] [WG14 N1570](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf), sections 6.2.5p9, 6.3.1.3, 6.3.1.8, 6.5p5 and 6.5.3.3p3.

[4] [SMT-LIB QF_BV](https://smt-lib.org/logics-all.shtml#QF_BV) and [FixedSizeBitVectors](https://smt-lib.org/theories-FixedSizeBitVectors.shtml). Only their standard finite-width operators are used. No new HIA interpreter or validator is introduced.
