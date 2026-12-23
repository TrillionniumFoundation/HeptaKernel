# Linux ktime_add_safe in HIA

This component implements the complete supplied-word behavior of Linux
`ktime_add_safe` at commit
[7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/torvalds/linux/commit/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d)
for the selected x86-64 LP64 representation. The HIA function has two raw
64-bit scalar arguments, one full-word scalar return and no effects.

The semantic source is the entire fixed
[kernel/time/hrtimer.c](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/hrtimer.c),
together with the fixed
[ktime header](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/ktime.h),
[time64 header](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h),
integer types and word-size headers. The lock binds complete files and extracts
the exact function, helper, macro and constant definitions. Its scope is
semantic source and type selection; it is not the recursive Linux C build.

## Contract

| Item | Value |
|---|---|
| Export | `native_linux_ktime_add_safe_v1` |
| Input | `lhs:u64`, `rhs:u64` |
| Return | `u64`, metadata scalar code 1 |
| Parameter codes | 1, 1 |
| Effects, imports, buffers and state | 0 |
| HIA profile | `hepta.hia.program.disjoint.v1` |
| Source shape | 1 function, 5 blocks, 16 instructions |
| Linux target selection | x86-64, LP64, 64-bit long, two's complement |

Every input bit pattern is admitted. Negative signed ktime values retain their
original bits in the scalar interface. The unsigned addition in
`ktime_add_unsafe` reduces modulo 2^64. On the selected Linux target, assigning
that word to `ktime_t` preserves the corresponding signed two's-complement
value. The three original signed comparisons then determine the return.

The fallback call uses `ktime_set(KTIME_SEC_MAX, 0)`. The first comparison in
`ktime_set` includes equality and therefore immediately returns `KTIME_MAX`.
Its multiplication branch is not evaluated at that boundary.

## Complete integer derivation

Let M = 2^64, H = 2^63 and K = H - 1. Decode the two input words into signed
integers a and b in [-H, H - 1]. Let r be the signed decoding of (a + b) mod M.
The Linux function returns K when r < 0, r < a or r < b, and otherwise returns r.

The independent reference module uses the following equivalent partition:

1. When both a and b are nonnegative, return min(a + b, K).
2. When both are negative and a + b < -H, return a + b + M.
3. In every remaining case, return K.

These cases cover the entire pair domain.

For the first case, a + b is between 0 and M - 2. Sums through K remain
nonnegative and are at least each operand. Larger sums decode to a negative
r and select the fallback.

For a mixed-sign pair, the mathematical sum is within the signed range.
A negative sum selects the first comparison. A nonnegative sum is strictly
less than the nonnegative operand, because the other operand is negative,
and selects one of the other comparisons. The fallback follows throughout
this partition.

For two negative operands, a + b is between -M and -2. A sum at least -H
decodes as negative and selects the fallback. A sum below -H wraps to
a + b + M in [0, K]; this result exceeds both negative operands and is
returned directly. In particular, MIN + MIN returns zero. MIN + (MIN + 1)
returns one. A negative operand is therefore meaningful input data and
cannot be handled by an unconditional rejection or a generic signed
saturating-add replacement.

## HIA realization

The first block forms the unsigned wrapped sum and checks whether its word
is below H. A false result is exactly the original negative-result case.

For the remaining comparisons, rank(x) = (x + H) mod M is used. For every
raw word x, rank(x) equals signed(x) + H. This is a strictly increasing
translation of the entire signed range onto [0, M - 1]. Unsigned comparison
of the ranks therefore implements each original signed comparison exactly.
The two branch blocks retain the original operand order, and the shared
fallback block returns the full K word.

Only existing unsigned addition, comparison, branch, constant and return
instructions are used. All five blocks are reachable, and all paths terminate.
The longest interpreted path is 15 instructions; 16 is the number of
instructions in the whole source.

## Source verification

The author binds 15 fixed inputs and 9 component files. The source reader
checks complete lengths, SHA-256, Git identities and file modes. Authoring
reproduces the HIA text, ABI and Linux lock deterministically and checks the
existing profile's capacities.

Fourteen source checks cover exact author output, ABI and definitions,
independent-reference imports, the complete inverse to the already published
bounded text interpreter, boundary corpus identity, full return words and
argument preservation, literal corner cases, exhaustive 2- through 8-bit
versions of the mathematical partition, full-width sign partitions and
commutativity, malformed input/case refusal, semantic mutants, grammar/type/
effect/cycle refusal, and private-copy source-reader mutations.

The independent reference model uses the sign partition above. The bounded
interpreter executes the HIA text through its explicit scalar instruction
whitelist. Its parser and evaluator are byte-identical to the published
ktime comparison interpreter after restoring the export-name tuple; the
ancestor is Git blob b3a2966ff488aa31e6b71286f534ff658a8d62ee.

The corpus includes power-of-two neighbors, both argument orders, diagonal
pairs, and partners immediately around both the sign and wrap boundaries.
Each saved vector retains both full input words, the independent expected
return, the interpreted return and the actual block path. Eight semantic
mutants have explicit distinguishing inputs. Twelve invalid source variants
exercise parser, type and control-flow checks.

Source/model results and native execution are separate stages. This source
component does not yet claim compilation, native invocation, guest boot or
default-runtime integration. The repository's full-Linux acceptance remains
HOLD until its broader implementation and qualification requirements close.
