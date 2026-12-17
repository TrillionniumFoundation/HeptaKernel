# Full-domain modular proof for Linux int_pow

## Statement and fixed source

The HIA source is `a8eeb1594398c38d56df8b5bdb9f70d628c7002a`. The original C is `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:lib/math/int_pow.c`, blob `0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c`. The public declaration in the same commit's include/linux/math.h is:

```c
u64 int_pow(u64 base, unsigned int exp);
```

For every unsigned64 base B and unsigned32 exponent E, the HIA terminates and returns the least nonnegative residue of B^E modulo M = 2^64. The zero exponent denotes the empty product, so B^0 = 1 for every B, including B = 0. This convention is exactly the original result initialization and loop condition.

This is a mathematical and source-level statement. No HIA validator, interpreter, SMT solver, compiler, native harness or CI run has executed this new source during preparation. Predicted metadata and expected solver answers are separate static artifacts.

## 1. C widths and defined unsigned arithmetic

The selected external ABI is x86-64 LP64. The original u64 type is an unsigned 64-bit type, and unsigned int is 32 bits. Complete original type/declaration references accompany the source. The retained generic integer definitions explicitly map u64 to __u64 and __u64 to unsigned long long. These references establish the intended integer types; the package does not claim a full kernel-header build or a measured native toolchain.

Both operands of `result *= base` and `base *= base` have unsigned64 type. Their C products are reduced modulo 2^64 by defined unsigned arithmetic. The HIA uses the already supported `int.mul.wrap` at u64 for precisely these two assignments. It introduces no signed arithmetic, no saturating arithmetic and no nonoverflow input precondition.

The C expression `exp & 1` is an unsigned32 low-bit test. The HIA uses a u32 mask one and compares the resulting u32 bit to zero. The C right shift has count one; the HIA uses `int.shr.checked` with a u32 count one and a u32 operand. Because 1 < 32, every legal call avoids a shift trap. The original declared trap effect remains 8.

There is no implicit restriction to small exponents or low32 bases. In particular, bases with their high32 bits set and exponents with bit31 set belong to the public domain.

## 2. Exact source order and control flow

The original C initializes result to one, tests exp at the top of the loop, conditionally multiplies result, shifts exp, squares base, and returns result.

The six HIA blocks preserve that order:

| HIA block | Original step |
|---|---|
| start | result = 1 |
| iteration | while (exp) |
| parity | if (exp & 1) |
| multiply | result *= base |
| advance | exp >>= 1, then base *= base |
| result | return result |

The false parity branch carries the old result directly to advance. The true branch carries the wrapped product there. Both paths pass the same current base and exponent; advance shifts the exponent before computing the base square.

The final iteration still computes the base square after the exponent becomes zero, as the original C does. That value will not be used by the result block, but the operation has not been removed or reordered.

The plain source contains one function, six blocks, eleven typed instructions and six terminators: two branches, three jumps and one return. There are no source calls, imports, memory operations, borrowed roots or allocation effects. These counts come from literal text inspection, not a claim that the language validator ran.

## 3. Modular loop invariant

Work in the ring R = Z / MZ, where M = 2^64. Write [z] for an integer's residue. Let the loop's current machine words be r, b and e, representing result, base and exponent. The invariant at the loop test is:

```
[r] * [b]^e = [B]^E,
0 <= r,b < M,
0 <= e < 2^32.
```

Initially r = 1, b = B and e = E, so the invariant is immediate. Ring exponent zero is the multiplicative identity, including when the base is zero.

For a positive exponent e, let s = e mod 2 and q = floor(e / 2). Then s is zero or one and e = 2q + s exactly. The source computes:

```
r' = (r * b^s) mod M,
e' = q,
b' = (b * b) mod M.
```

The branch implements b^s without introducing a power instruction: it either carries r or multiplies r by b once.

Using ordinary exponent laws in a multiplicative monoid:

```
[r'] * [b']^e'
 = [r] * [b]^s * ([b]^2)^q
 = [r] * [b]^(s + 2q)
 = [r] * [b]^e
 = [B]^E.
```

Reduction modulo M may happen after each multiplication because the reduction map preserves products. This proof does not require the intermediate mathematical products to fit in 64 bits. The machine results are precisely their least nonnegative residues, so the range clauses remain true.

When the next loop test sees e = 0, the invariant becomes [r] = [B]^E. Since the machine word r lies in 0..M-1, it is the unique required unsigned64 result.

## 4. Termination and iteration count

For every positive unsigned32 e, floor(e/2) is a nonnegative integer strictly smaller than e. Thus the loop terminates by descent.

More precisely, after j iterations the exponent is floor(E / 2^j). This follows by repeated unsigned logical right shift. It is zero by j = 32 for every declared input. For E = 0 the loop takes zero iterations; for E > 0 it takes floor(log2(E)) + 1, between one and 32.

The source contains no artificial loop counter or new case cap. This bound follows entirely from the original unsigned32 parameter and count-one shift. Arithmetic right shift would fail to establish it for exponents with bit31 set; the negative control fixes E = 0x80000000 to expose that difference.

## 5. Boundary cases and wrap behavior

For E = 0, initialization followed by the first loop test returns one. The base is never multiplied, including when it is zero.

For B = 0 and E > 0, every base square stays zero. Some processed exponent bit must be one, so the first accepted multiply sets result to zero and subsequent operations preserve zero.

For B = 1, both result and base remain one at every round, so all exponents return one.

For B = M - 1, the base represents -1 in the ring. Its first square is one modulo M, and all later squares stay one. Consequently the result is M - 1 for odd E and one for even E, including E = 0. This is intentional unsigned wrap, not an overflow error.

For arbitrary B, E = 1 returns B with all 64 bits intact. E = 2 returns the low64 bits of the exact 128-bit square. E = 3 returns the low64 bits of the exact 192-bit cube. The SMT obligations use these independently widened products as additional checks; they do not narrow the general exponent domain.

No signed C overflow, undefined shift or division is involved. The proof applies to all declared unsigned inputs without an arithmetic OPEN exception.

## 6. ABI and predicted metadata

The external name is exactly `int_pow`. Its first parameter has type u64/code 1 and its second parameter u32/code 3. The return has type u64/code 1. There are two scalar machine argument words, within the unchanged original six-word ABI gate.

The metadata is one 320-byte export record after the 32-byte HIALVW01 header: 352 bytes in total. It has kind 2, name length 7, arity 2, parameter codes [1,3], result code 1, effect mask 8, symbol index 2, source-call count zero and contract 1. Unused parameter slots and name bytes are zero.

The view-profile contract does not invent a memory precondition for scalar arguments. There are no imports or external relocation records. The original compiler still emits one internal SysV wrapper call to the HIA body; zero source calls does not assert the absence of all machine CALL instructions.

These complete expected metadata bytes are predicted from the unchanged original writer. Actual ELF text size, object bytes, ABI behavior and stack bounds remain unobserved. Existing toolchain locks, operations, profiles and graph effect allowlists are unchanged.

## 7. Proposed SMT obligations

The frozen QF_BV file contains ten expected-UNSAT obligations and five expected-SAT negative controls. They have not run.

The positive obligations check:

- All unsigned32 exponents' low-bit interpretation and exact 33-bit decomposition e = 2q + s.
- Strict exponent descent and a finite symbolic chain of 32 logical shifts reaching zero.
- Low64 wrapping multiplication against the low64 bits of an exact 128-bit product.
- The complete local HIA/C round state and operation order.
- All 64-bit bases at exponents one, two and three, with widened square/cube references.
- Base one's round fixed point and base M - 1's parity reduction.

The general proof for every exponent is the modular induction in Section 3. The SMT file neither adds an unconstrained `pow` function nor claims a full symbolic loop execution. Its local word checks and bounded fixed-exponent checks complement that proof.

The negative controls deliberately invert the odd guard at B=3,E=1; replace squaring by doubling at B=3,E=2; truncate base 2^32 to u32 at E=1; use arithmetic shift for E=2^31; and replace the initial/zero-exponent result one by zero. Their witness values are fixed in the plan. No mutant changes the HIA, original C or compiler.

A future solver run must preserve exact input, tool identity/version, command, environment, bounds, raw stdout/stderr and exit status. Unknown, timeout, parser error, missing/reordered responses or an unexpected witness must fail. The expected sequence is not an execution receipt.

## 8. Remaining validation

After independent review of the source, complete C mapping, ABI and proof, a separate original58c observer can make two exact-source compilations under the existing 120-second bound. It must preserve and compare the complete two outputs, ELF layout, one global symbol, 352 metadata bytes, parameter codes [1,3], effect8, contract1 and zero external relocations.

A future measured native harness can call the exact u64/unsigned-int prototype, check zero/one and full-width boundaries, compare all selected small exponents with a separate repeated-multiplication oracle, and compare broader values with the unchanged original C reference. Finite native cases qualify their actual ABI observations; they do not substitute for the complete modular proof.

No solver result, original compiler result, native result, ILP32 calling convention or live kernel replacement is claimed by this source package.
