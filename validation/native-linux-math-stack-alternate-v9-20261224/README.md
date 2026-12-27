# Twenty-two-object ordinary math alternate v9

The original v8 remains immutable. New heterogeneous `mult_frac`
ordinary numeric alternative retains the original value assignment,
integer promotion, both division stages and flags. The value path now
checks invalid type codes and both division guards directly: flags 1/8
were the only original refusal bits. The documented narrowing and
intermediate signed overflow bits remain in the separate flag path.
For normalized signed32 or signed64 addition, an overflow occurs
exactly when both operand signs agree and the normalized result sign
changes. The sign-bit conjunction `(a xor result)&(b xor result)`
therefore detects the original overflow in either width. For signed64
product, with nonzero second operand, signed mathematical magnitude
exceeds its limit iff `abs(a)>limit//abs(b)`, using limit 2^63 for
negative product, otherwise 2^63-1. Unsigned magnitudes represent MIN
without overflow; zero divisors are excluded before canonical quotient.
No original wrap arithmetic is replaced by a different strict verdict.

Old, new forward and reverse native, independent Python, original GCC
O0/O2 wrap, original strict UBSan agree on the complete original
135169 rows (129607 division-defined, 99964 strict GCC profile, 5558
first and 4 second division UB). All 512 type combinations represented;
3071 actual i386 wrap, 2312 strict original. Exact transcript remains
787540aea343bcee41aef0dae3b0e38ee52a01a0f7c98d29bf64bc00d5fdae5c.
Six actual wrong-value mutants, four omitted-provider link failures,
and four original UBSan controls retained. Stack raw 4080/3472 yields
16360/14536 inclusive under the unchanged 3*(raw+8)+4096<=16384
ordinary planning gate. Independent external combined C guard remains
separate; this is not kernel stack operation or a production switch.
All 221 original external ABI imports replay with unchanged consumer.
