# Linux unsigned-word LCM values, v1

## Source candidate

This independent, unexecuted candidate covers the complete `lcm` and
`lcm_not_zero` family in Linux `lib/math/lcm.c`, fixed at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It supplies 32-bit and 64-bit
unsigned-long value profiles through four ordinary scalar-u64 exports.

Preparation, source tests, HIA compilation, decoder, gate, native load/call,
guest and privileged execution counts are all zero for this candidate. The
existing `lib/math` source-family obligation remains `NOT_IMPLEMENTED`.
This proposal does not edit inventory statuses or claim recursive Linux build
closure, Kconfig selection, kernel integration or rewrite completion.

At repository context `fb50257fde6996eadb76a4e875bb69d26220eb4f`, the complete
source tree had 540 leaves and no LCM-named implementation. Searches for
`native_linux_lcm` and `lcm_not_zero` returned no code result. The fixed
coverage entry still records the 24 `lib/math` leaves as `NOT_IMPLEMENTED`.

## Fixed Linux contract

The complete `lib/math/lcm.c` is 482 bytes, Git
`6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6`, SHA256
`28e70a2845b53d2c693da9154b23cf7db3fde34de4d6fb743e45c1746aed178c`.
The complete `include/linux/lcm.h` is 275 bytes, Git
`0db3efd56efbbe478dff8d81b18ce655fb3a250a`, SHA256
`28fdc924017ba93184cac351ee25440ea56768d01c8c1982a57b233dbd3e24e2`.
Both were read from the fixed commit in the Greg Kroah-Hartman and Torvalds
repositories with identical bytes; the source lock uses the Torvalds locator.

The value operations are preserved in this order:

1. Convert both supplied words to the selected unsigned-long width.
2. For `lcm`, return zero if either converted operand is zero.
3. Otherwise divide `a` by `gcd(a,b)`, then multiply by `b` with selected-width
   unsigned modulo arithmetic.
4. For `lcm_not_zero`, test that computed wrapped LCM and, when it is zero,
   return the source's `b ?: a` expression.

The GNU omitted-middle conditional expression selects the already evaluated
`b` when nonzero, otherwise `a`. Here both operands are supplied values.
The complete original text, including that expression, is locked.

| Export | Linux function | Width | Parameters | Result |
|---|---|---:|---|---|
| `native_linux_lcm32_v1` | `lcm` | 32 | two raw u64 words | zero-extended wrapped u32 |
| `native_linux_lcm64_v1` | `lcm` | 64 | two raw u64 words | full wrapped u64 |
| `native_linux_lcm_not_zero32_v1` | `lcm_not_zero` | 32 | two raw u64 words | zero-extended wrapped u32 |
| `native_linux_lcm_not_zero64_v1` | `lcm_not_zero` | 64 | two raw u64 words | full wrapped u64 |

All four records have parameter codes `[1,1]`, result code 1, two register words,
effect mask 8, no imports, no buffer and no state. Metadata is independently
fixed by `32 + 320 * 4 = 1312`. The 32-bit profiles model numeric C conversion
and arithmetic through a u64 carrier; no 32-bit native ABI has been executed.

For positive operands, the exact LCM has 2-adic order
`max(v2(a),v2(b))`, strictly below the selected width. Its wrapped result
therefore cannot be zero, even when the unbounded LCM exceeds the word range.
This also explains the symmetry of the complete not-zero function. The HIA
nevertheless retains the original result test and fallback branch.

The independent oracle uses Euclidean remainder on unbounded Python integers,
forms the full product `a*b`, divides by the mathematical GCD, and then applies
the width modulus. This differs from the HIA's divide-first computation.
LCM(maximum, maximum) equals the maximum word; prematurely wrapping the product
before division instead produces zero. LCM of adjacent maximum words wraps to
two. No saturation or no-overflow assumption is used.

## Complete helper ancestry and bounded interpretation

The HIA has seven functions, 50 blocks and 175 IR instructions. Four public
wrappers use two private GCD profiles and a private divider. Six call sites form
a fixed acyclic graph with at most three active frames. Function-wide SSA names
are unique.

Both GCD bodies are complete copies from frozen candidate
`1465ccff65b6e0e693c842ff2bfba6840c973b9e`, changed only in their function names.
The entire parent HIA remains data. A five-edit whole-module proof reconstructs
this source and restores the complete GCD parent. This reuses the exact numeric
definition; it transfers no GCD source or native execution qualification.

The divider is derived from the complete published ktime-delta HIA
`768d887f966b3dae1214a7a60f8858dee6251fa5`. Its full old constant-1000 function
and new function are retained in the lineage. The two literal divisor
instructions are replaced by a supplied divisor carried through every block.
All original 64-round quotient/remainder arithmetic is retained. Public callers
supply a strictly positive GCD after both operands pass zero checks.

After k processed numerator bits the divider invariant is
`prefix = quotient * divisor + remainder`, `0 <= remainder < divisor`,
and `remainder < 2^k`. Before each shift, k is less than 64. Thus
`2*remainder + next_bit <= 2^64-1`, even with a divisor above `2^63`.
The candidate is less than twice the divisor, so one subtraction suffices.
The quotient prefix has the same finite-prefix bound. Only shift indices
63 through 0 are used.

The reused GCD bound is `44*W-15` instructions and `14*W-5` blocks.
The divider executes exactly `904 + 3*popcount(quotient)` instructions,
at most 1096, and exactly 195 blocks. Including both wrapper layers gives:

| Width | Instruction bound | Block bound |
|---:|---:|---:|
| 32 | 2512 | 643 |
| 64 | 3920 | 1091 |

The typed interpreter keeps the existing 4096-instruction fuel limit and uses
2048 blocks with an explicit call-depth limit of three. These are text-reader
bounds; compiler, native stack, loader, gate and toolchain policies are unchanged.
All checked shifts retain the required trap effect bit 8.

## Complete source data and author

There are 33 pinned data inputs: 20 complete Linux files and 13 compiler/profile,
parent, literal and inverse files. Nine current HIA/ABI/lock/author/reference/
corpus/interpreter/control/document files make the declared source set 42.

The Linux set includes all four LCM/GCD function definitions, both declaration
headers, the complete binary-GCD branch and dispatch, swap and bit-scan context,
and the unsigned-type/word-width headers. It is a selected explicit source set,
not recursive C include or configuration closure.

Three existing compiler Python files are data-only fixtures establishing
unchanged scalar codes, wrap operations, checked-shift effects and typed calls.
The Disjoint profile lock is retained byte for byte. Parent `.py.txt` and
`.hepta.txt` files are never imported or executed.

The author deterministically verifies or emits the exact HIA, ABI and source
lock. Its complete `identity`, `json_bytes`, `read_pins`, `render`, `emit`
and `main` functions are unchanged parent bodies. There is an eleven-edit full
author inverse. The typed interpreter has a sixteen-edit full inverse preserving
the complete strict `typed`, `parameters` and `arguments` helpers.

## Planned source controls

The corpus preserves both complete original GCD pair-generator functions,
`boundary_pairs` and `pairs`. It applies each pair domain to both LCM functions:
7216, 7664, 7216 and 7664 rows, totaling 29,760 unique labels. Every full raw-u64
input and high-bit alias is retained. No output buffer is introduced.

The candidate has 128 independent literal facts and 20 new named source tests:

- complete corpus and literal comparison with the independent wide oracle;
- 221 full-width private divisions, each checking all 65 prefix states;
- zero and high-carrier aliases, wrapping and divide-before-multiply witnesses;
- symmetry, exact scaling, modular product and positive-result 2-adic properties;
- 42 scoped HIA mutants that must return a wrong value, three checked-shift
  failures and four deliberate fuel failures;
- 50 parser refusals for SSA, typed edges, constants, exact graph and recursion;
- 93 exact Python carrier/entry/fuel/trace/divisor refusals before admission;
- four pinned-identity and twelve fixed-source refusals;
- complete parent restoration, deterministic generation and counter census.

Fixed-source refusals test source binding and need not change numerical behavior.
Each of the 42 numerical mutants has a distinct-result witness.

Derived stream counts are corpus 29,760, goldens 128, properties 2256, mutants 45
(42 wrong returns and three shift exceptions), parser refusals 50 and call events
64,328. Planned interpreter attempts/returns are 32,164/32,157, retaining all
seven intended exceptions; parse attempts are 96. These are source derivations,
not observed results. Future original reports, streams and process state must
supply actual counts.

Six complete source-I/O/text helpers are unchanged from the GCD controls, with
a six-edit whole-file inverse. All 20 LCM methods constitute new qualification.
No older GCD, Hweight, int_sqrt or ktime source suite is rerun or credited here.

## Future source-only entry

The control script accepts a fresh canonical absolute output directory outside
the source root:

```text
/usr/bin/python3 -I -S -B ABS_ROOT/tests/test_linux_lcm_v1.py --output ABS_OUTPUT
```

It inserts its own explicit tests/tools paths, preserves complete attempts,
returns, exceptions and full-width JSON integers, and emits six complete JSONL
streams, snapshots, counters and the original report. A bounded outer barrier
and exact preparation/source requests require a separate review. This document
does not authorize a process.

Main, the shared native runner, static helper, Makefile, CI workflows and existing
source files are not changed by this candidate.
