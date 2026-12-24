# Supplied-word Linux gcd profiles — source candidate

This candidate implements the numerical result of Linux `gcd(unsigned long a, unsigned long b)` at fixed commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It is an unexecuted source candidate. No author, interpreter, source suite, compiler, loader, machine code, kernel, guest or privileged path has been run for this leaf.

## Exact value contract

Both exports receive two complete raw unsigned 64-bit words. Each input must be an exact integer in 0 through 2^64−1; booleans, floating point values and out-of-range values are rejected by the source oracle and bounded interpreter.

| Export | Selected C value profile | Result |
| --- | --- | --- |
| native_linux_gcd32_v1 | Normalize both arguments to their low 32 bits before any zero test | Complete unsigned gcd of those two normalized values, zero extended |
| native_linux_gcd64_v1 | Preserve both arguments in full | Complete unsigned gcd, including results with bit 63 set |

The zero convention is `gcd(0,0)=0`, `gcd(a,0)=a` and `gcd(0,b)=b` after the selected normalization. Results 0, 2^63 and 2^64−1 are ordinary numerical data.

Both future machine signatures use two u64 carriers and a u64 result. The 32-bit wrapper describes the C conversion and arithmetic value profile. It does not establish an executed ILP32 machine ABI. Source-only qualification cannot establish a native ABI, linked program, kernel configuration or system integration.

## Fixed source context

The complete `lib/math/gcd.c` and `include/linux/gcd.h` are pinned. The lock retains both complete definitions, `gcd` and `binary_gcd`, the declaration, and the surrounding static-key declaration. Eighteen selected Linux files provide unsigned types, 32/64-bit word-size conditions, bit-scan context, swap and static-key macros.

The HIA body follows the loop-normalized fallback that is present in the fixed `gcd` definition. The original fast helper and its conditional dispatch remain intact in the reference data. This leaf does not read a static key, select a running kernel configuration, execute a bit-scan instruction or access hardware. The selected context is not a recursive kernel build closure.

The fixed compiler source already admits `bit.or`, the wrapping arithmetic and the typed branches used here. Checked right shifts retain effect mask 8. Their canonical shift amount is exactly 1. There is no compiler change or relaxed effect rule.

## Numerical reasoning

After nonzero normalization, let `r = (a | b) & -(a | b)`. It is the smaller power of two dividing the two inputs. Computing the negation in the u64 carrier and then ANDing with the normalized word gives the same isolated bit for either selected width.

Shifting an operand while its r bit is clear removes only powers of two that are absent from the other operand. It therefore preserves the gcd. Once both quotients `A=a/r` and `B=b/r` are odd, the code checks equality and puts the larger first. If `A>B`, it subtracts B and halves once. It then either halves again or first adds B and halves, matching the fixed fallback:

- if `(A−B)/2` is even, the new quotient is `(A−B)/4`;
- otherwise, the new quotient is `(A+B)/4`.

Both branches yield a positive integer, preserve the gcd with B, and make the new larger operand strictly less than half its former value. The correction addition cannot overflow: before that addition the unscaled value is `(a−b)/2`, so adding b yields `(a+b)/2<a`.

Let S count the normalization shifts and T count completed ordered subtraction transformations. The sum of the two positive operands' bit lengths starts at most 2W and decreases by at least one for each such operation. Thus `S+T <= 2W−2`. A correction branch count C satisfies `C<=T`.

The instruction costs derived from the complete source are 8 for normalized left zero, 11 for right zero, 21+7Sb for an early right-equals-r return, and otherwise 27 or 29 plus 7S+20T+2C. A conservative bound is `44W−15`: 1,393 instructions for W=32 and 2,801 for W=64. The block-entry bound `14W−5` is 443 or 891. The bounded interpreter limits are 4,096 instructions and 1,024 block entries. These are static bounds, not measured execution maxima.

## Independent reference and finite inputs

The oracle uses repeated Euclidean division and remainder. It does not implement the HIA binary-shift body and does not import the author, interpreter or source renderer.

The case generator preserves raw arguments and unique labels. Its proposed inventory is 7,216 rows for the 32-bit profile and 7,664 for the 64-bit profile, totaling 14,880. Each profile includes:

- 48 explicit boundary pairs, including both zeros, one zero, equal words, maximal words, high-bit values, common factors and reversed pairs;
- all 4,096 pairs in the low-six-bit Cartesian product;
- ten power-of-two and neighbor pairs at each selected bit position;
- four common-power pairs per selected bit position;
- the last 32 fitting Fibonacci neighbor pairs in both orders;
- 2,048 deterministic full-u64 pairs;
- 512 high-word alias pairs, retained as complete raw words.

An additional fixture records 112 explicit expected values. Its independent pure-integer review retains divisibility and Bézout certificates in decimal strings. This is static data review; it is not HIA interpretation or execution credit. Values beyond JavaScript's exact integer range remain complete integers in the Python fixture and ABI JSON. No parsed JavaScript Number is used to serialize them.

## Planned source controls

The next bounded source suite will check complete author regeneration, all pinned bytes and modes, exact Linux definitions and declarations, ABI and effect metadata, fixed grammar and whole-function SSA uniqueness, all labeled corpus rows, literal values, and the exact-width zero/high-word rules.

Traced runs will check that all loop operands remain in range and positive where required, r stays a positive power of two, both operands retain r as a common divisor, every ordered subtraction uses strictly descending operands, gcd invariants hold under the independent division oracle, and the measured instruction/block counts satisfy the proved bounds.

Meaningful semantic mutants will cover premature zero tests, wrong width masks, wrong isolated bit, swapped comparison, removed or altered correction, wrong shift amount, a lost output high word and incorrect zero returns. Parser controls will cover whole-function repeated results and block parameters, unknown operands, wrong edge arity/types, changed signatures, missing effects, forbidden operations and malformed boundaries. Admission refusals and deliberate fuel/checked-shift exceptions will retain distinct call/return accounting.

These checks are planned until a complete suite and exact request are independently reviewed and actually run. No PASS count is claimed here.

## Source identity and downstream boundary

The HIA has two functions, 30 blocks and 98 instructions. Both export records use parameter codes [1,1], result code 1, effect mask 8 and metadata contract 1. The expected single-object metadata size is 32+320×2=672 bytes. There are no buffers, imports, memory effects, clock accesses or stateful operations.

The author declares 26 fixed data inputs and nine leaf source files, for a planned 35-file source inventory. Actual closure, modes and module reads still require fresh preparation. The VM is derived through complete positional forward/reverse edits from an existing typed-loop interpreter. The author has complete immediate and original-parent inverse proofs. Parent source qualifications are not transferred.

A later ordinary native adapter could preserve the existing tuple arguments with `output_index=None`, scalar roots empty and only alignment offset zero. That proposal would need its own actual source closure, tool identities, static admission and native evidence. No shared runner, Makefile, workflow or live registry has been modified by this candidate.
