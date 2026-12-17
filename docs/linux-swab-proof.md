# Exact unsigned byte reversal for the two Linux scalar interfaces

This is a source proof and a plan for independent counterexample queries. No
solver, original HIA compiler, native executable, model, or CI job has run for
this component. The proposed HIA source is `src/linux_swab.hepta.in`. Its complete
identity, source spans, masks and byte-to-byte mapping are bound by
`compatibility/linux-swab-source-relation.json`; all original inputs are listed
in `compatibility/linux-swab-inputs.json`.

## Original scope and types

The baseline is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete original
`include/uapi/linux/swab.h` is Git
`01717181339eb0fb5128668ca13f38205c03fa28`. It defines `__swab32` and `__swab64`
as function-like macros, with builtin, constant-expression and inline-function
routes. The complete `include/linux/swab.h` preserves the public kernel aliases
`swab32` and `swab64`. This work supplies two real linkable HIA functions using
the existing macro names. It does not assert that Linux previously exported
link symbols with these names.

The original generic type header `include/uapi/asm-generic/int-ll64.h`, Git
`1ed06964257c384b9a8cb0df90a650d043f8f232`, makes `__u32` unsigned int and `__u64`
unsigned long long. The ABI under consideration is x86-64 LP64 with 8-bit bytes,
32-bit unsigned int and 64-bit unsigned long long. Every bit pattern of either
unsigned input type is in the domain. No sign, range, alignment, alias or
concurrency precondition is added to these scalar values.

Pointer, in-place and array interfaces, `__swab16`, `__swab`, `__swahw32`, and
`__swahb32` are not new exports. No memory behavior is inferred from the scalar
proof. C caller expressions are evaluated before the scalar call; HIA does not
emulate preprocessing, compile-time detection or side effects of an expression
substituted into a macro.

## Specification as an integer permutation

Let the width be `w = 8 L`, where `L` is 4 or 8. For an arbitrary input integer
`0 <= x < 2^w`, define each byte

`b_i = floor(x / 2^(8i)) mod 256`, for `0 <= i < L`.

Then `0 <= b_i <= 255`, the expansion
`x = sum_i b_i 2^(8i)` is unique, and the required result is

`R_L(x) = sum_i b_i 2^(8(L - 1 - i))`.

Its maximum is `sum_i 255 * 2^(8i) = 2^w - 1`, so the mathematical result is
representable at the same unsigned width. There is no truncation of meaningful
input bytes and no narrower case domain.

Equivalently, input bit `8i + r`, for `0 <= r < 8`, moves to output bit
`8(L - 1 - i) + r`. Bits within each byte keep their order. This distinction
excludes bit reversal, half rotation, and swapping only adjacent bytes.

## Each HIA instruction and each original constant-macro term

For byte `i`, the HIA mask is exactly `255 * 2^(8i)`. Thus

`x & (255 * 2^(8i)) = b_i * 2^(8i)`.

Write `d_i = 8(L - 1 - 2i)`. If `d_i` is positive, the code shifts the masked
value left by `d_i`; otherwise it shifts right logically by `-d_i`. Both cases
produce exactly `b_i * 2^(8(L - 1 - i))`.

For the 32-bit export the four moves are left 24, left 8, right 8 and right 24.
For the 64-bit export they are left 56, left 40, left 24, left 8, right 8, right
24, right 40 and right 56. Every shift count is nonnegative and strictly less
than the declared operand width. The original checked-shift lowering traps only
for a count outside that width; consequently this source never reaches that
trap on a typed input. The complete original effects encoding still requires
the declared `trap` effect, encoded as 8. No existing profile or graph allowlist
is changed to accommodate it.

Every masked left shift also fits the unsigned width without discarding a high
bit: its highest possible output bit is
`8(L - 1 - i) + 7 <= 8L - 1`. Every right-shifted value is an exact multiple of
the needed power of two before the shift, so no nonzero low bit is discarded.

The destination intervals for different input bytes are disjoint. Therefore
bitwise OR of the moved terms equals their ordinary integer sum; there is no
carry between terms. Associativity of OR permits the HIA's balanced tree in
place of the original macro's left-associated OR expression. The result is
`R_L(x)` for every input in the full unsigned type.

The complete original `___constant_swab32` and `___constant_swab64` macros use
these same masks and displacements. They cast operands and constants to `__u32`
or `__u64`. Unsigned C shifts use counts strictly below width, and the bounds
above establish representability even without appealing to modulo truncation.
All four or eight original terms, every continuation line, and the final
expression are retained verbatim in the source relation. The relation does not
replace a function body by a name, line number or partial newline slice.

## 64-bit route through two 32-bit values

The original `__fswab64` optionally sets `h = x >> 32`, `l = x & (2^32 - 1)` and
returns `(reverse32(l) << 32) | reverse32(h)`. Here `l` contains bytes 0 through 3
and `h` contains bytes 4 through 7. `R_4(l)` contributes, in increasing output
byte order, bytes 3, 2, 1, 0. Moving it to the high half places those at output
bytes 4 through 7. `R_4(h)` contributes input bytes 7, 6, 5, 4 to output bytes
0 through 3. Together the output's low-to-high bytes are exactly
7, 6, 5, 4, 3, 2, 1, 0, which is `R_8(x)`.

The upper-half shift casts to `__u64` first, its count is 32, and the result fits
64 bits. The two halves are disjoint. The lemma is conditional only on the
32-bit leaf implementing its stated byte-reversal contract, which the generic
leaf proof above establishes. The selected 64-through-32 C reference will use
the original unchanged header under its own defined configuration.

## Other upstream dispatch routes

For a nonconstant value without an architecture helper, `__fswab32` and the
direct branch of `__fswab64` return the same original constant-macro expression.
For a constant value, the public macros select that expression directly.

The builtin branches request the C compiler's 32- or 64-bit byte-swap primitive.
The fixed original x86 header, Git
`cd3fd8ddbe9a31d25ae0e49e92929d997eb4b374`, uses `bswapl` and (for x86-64)
`bswapq`. These routes have the same public byte-reversal value contract. The new
source proof does not prove GCC, an assembler, a CPU instruction, or a different
architecture implementation. Their actual finite native comparison remains a
separate future observation. The full original x86 header, including its i386
branch, is retained, but there is no new i386 or other-architecture ABI claim.

No configuration changes the value domain of the two HIA exports. The matrix in
`compatibility/linux-swab-config-mapping.json` identifies exactly which original
source branch each numeric claim refers to and which implementation obligations
remain external.

## Consequences checked by independent queries

Reversal is an involution because applying `i -> L - 1 - i` twice gives `i`.
Hence `R_L(R_L(x)) = x`. It is bijective and retains all input information.
The individual-bit relation can also be written as

`bit_j(R_L(x)) = bit_(j xor (w - 8))(x)`.

For widths 32 and 64, `j` ranges over all 5-bit and 6-bit indices respectively;
the XOR reverses the byte index and leaves the low three within-byte bits
unchanged. It never produces an out-of-range index. These consequences are
separate checks of the primary permutation, not assumptions that replace it.

The SMT source is quantifier-free bitvectors. Its HIA expressions use the
literal masks, fixed shifts and balanced OR tree. Its primary oracle uses
`concat` of individual 8-bit `extract` terms, not the same mask-and-shift code.
Seven positive queries negate the 32/64 permutation, the two involutions, the
64-through-32 identity, and the two arbitrary-bit relations. Each is expected
mathematically to be UNSAT. These are planned results, not recorded solver
outputs. Every query retains the existing 60-second timeout and the planned
solver process remains bounded by 600 seconds.

Four independent negative queries deliberately substitute identity or a
half-word rotation. Input 1 distinguishes identity from byte reversal at both
widths. Inputs `0x01234567` and `0x0123456789abcdef` distinguish half rotation
from reversal. The source fixes each input, requests a counterexample and prints
its value and relevant results. Their expected SAT results and exact values are
part of the plan; no solver has supplied them yet. A reader must reject unknown,
missing, extra, reordered, error or unexpected results rather than infer PASS.

## Compiler and native qualification boundary

The unchanged original views compiler has SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`, size 810,457
bytes and a complete 43-file retained input inventory. Any future observer must
invoke this compiler exactly twice, with its original 120-second per-call limit,
and retain the raw output and stderr from both invocations. Both ELF outputs,
their complete symbol tables, zero imports/relocations, and two original
metadata records must agree. The predicted metadata is 32 + 2 * 320 = 672 bytes,
with parameter/result codes 3/3 and 1/1, effects 8, contract 1 and export symbols
`__swab32`, `__swab64`. This source package contains a prediction, not a compiled
object or evidence that those checks passed.

An isolated native fixture will preserve the original Linux header and compare
the HIA functions with the generic expression, original inline dispatch,
builtin route, 64-through-32 route and original x86-64 assembly route. Its
independent scalar oracle will reconstruct bytes in a loop. Full finite input
and output rows, explicit wrong-result controls, original stdout/stderr,
tool/environment identities and failure evidence are required before claiming
an actual ABI result. Such an observed finite result does not itself prove a
compiler correct for all programs or integrate the component into Linux.

## Non-duplication and scope of the source check

At HeptaKernel commit `5da03359c643733da03510798b60efcc8bcd027d`, all 443 files
directly in `src/` (13,082,482 bytes) were fetched and individually hashed. The
saved directory and scan list every full identity. The explicit swab, bitrev,
byte-swap and byte-reversal symbol search had zero matches. This is a complete
text inventory for those names, not a new HIA validator or an assertion that
arbitrarily renamed arithmetic has been semantically classified. The Linux
bitrev header was also read: it supplies 8/16/32-bit interfaces and does not
define a new `__bitrev64` to bind. This package therefore adds the two actual
swab interfaces without inventing a Linux symbol or duplicating a named source
component.
