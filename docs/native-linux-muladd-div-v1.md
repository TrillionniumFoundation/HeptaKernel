# Generic Linux u64 multiply/add/divide v1

## Scope and qualification stage

This module implements the ordinary unsigned numeric operation specified by the
generic LP64 Linux `mul_u64_add_u64_div_u64` function, and the two original
`math64.h` macros that select its addend. The target is pure HIA with three
scalar exports, no buffers, no external symbols, and no memory access.

The correct HIA implementation has been compiled and qualified in an ordinary
x86-64 host campaign: 9,813 correct-implementation cases match both the fixed
original Linux C implementation and independent exact-integer models. Three
deliberately incorrect HIA implementations are detected by their distinguishing
witnesses. Producer and independent root saved-result replays both pass.

This is qualification of standalone ordinary host adapters. Guest executions
are zero, default kernel runtime adoption remains false, and full Linux
acceptance remains HOLD. The earlier source publication is preserved separately
as commit 7bf635d2f0cf70bbdac3853049dfb46809346b84.

The adapter explicitly defines a numeric refusal for a zero divisor. It does
not reproduce the original C division-by-zero exception, any architecture
override's trap behavior, BITS_PER_LONG=32 execution, or the evaluation side
effects of caller expressions passed to the original macros.

## Fixed originals

Repository: `gregkh/linux`.
Commit: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

All four files are retained in full, unchanged, under
`tests/linux_reference/muladd_div_v1_locked/`.

| Upstream path | Bytes | Git blob |
| --- | ---: | --- |
| lib/math/div64.c | 8383 | 0b10ded09a9bc1a571e4c699c788c06d3f88000d |
| include/linux/math64.h | 11555 | 99189410d4bb73dd8ecaf63f998b87ca47d31506 |
| include/vdso/math64.h | 1325 | 22ae212f8b28fe0323d3e5b707c09d516a282b83 |
| include/asm-generic/div64.h | 6173 | 25e7b4b58dcf55a395b9db72e01f2cd220da58a0 |

The source lock binds byte lengths, SHA-256 digests and Git blob identities.
The host reference must use the unchanged generic function and the unchanged
two macros with BITS_PER_LONG=64, unsigned long width 64 and BITS_PER_ITER=32.
No architecture-specific replacement is selected. The generic source's native
u128 multiplication helper and its split-u32 alternative both calculate the
same exact numerator. The target does not depend on a u128 instruction or C
helper.

Primary sources:
[div64.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/div64.c),
[math64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math64.h),
[vdso/math64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/math64.h),
[asm-generic/div64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/div64.h).

## Versioned scalar ABI

Every argument and result is a full u64. Argument kind is 1 and effects is 8.
There is no low32 or low8 input projection.

Let W=2^64 and M=W-1. For d>0:

| Export | Parameters | Returned value |
| --- | --- | --- |
| native_linux_mul_u64_add_u64_div_u64_v1 | a, b, c, d | min(floor((a*b+c)/d), M) |
| native_linux_mul_u64_u64_div_u64_v1 | a, b, d | min(floor((a*b)/d), M) |
| native_linux_mul_u64_u64_div_u64_roundup_v1 | a, b, d | min(floor((a*b+d-1)/d), M) |

Multiplication and addition in these formulas are exact integer operations.
The numerator is not truncated to 64 bits. All three entries return M for d=0
before doing any product or division. The roundup entry also rejects d=0 before
calculating its addend.

M has three distinct meanings, so it cannot identify whether the original
algorithm was entered:

| Base-function arguments | Result | Original algorithm entries required |
| --- | ---: | ---: |
| (0,0,0,0) | M | 0: adapter refusal |
| (M,1,0,1) | M | 1: exact representable maximum |
| (M,1,1,1) | M | 1: positive-divisor saturation |

The C reference wrapper's observation getter must therefore report one original
algorithm entry iff d>0, independently of the result. A warning-request field,
if packed in the getter's high word, is zero for this API. No kernel warning
output or concurrency behavior is claimed.

## Exact product and addend proof

Write a=a0+Q*a1 and b=b0+Q*b1 with Q=2^32 and each limb in [0,Q-1].
The four products pij=ai*bj each fit in u64. Set

- T=(p00>>32)+low32(p01)+low32(p10);
- product_low=(low32(T)<<32) | low32(p00);
- product_high=p11+(p01>>32)+(p10>>32)+(T>>32).

Expanding these equations gives a*b=product_high*W+product_low exactly.
T is at most 3*Q-4. The two fields in the bitwise OR occupy disjoint halves.
The final product_high is at most W-2; its nonnegative partial sums therefore
also fit in u64.

The target then computes added_low=wrap64(product_low+c). The comparison
product_low>added_low detects exactly the one possible carry. Adding that carry
to product_high gives the exact added_high. In particular,

N=a*b+c <= (W-1)^2+(W-1)=W^2-W < W^2.

Thus no 128-bit overflow is possible, and the high-word increment also fits
u64. The source has an explicit carry block: no information is lost by the
low-word wrapping addition.

For the original multiply-only macro, c=0. For the original roundup macro,
c=d-1 after d>0 admission. Their scalar-value semantics are therefore exact
specializations of the same base entry.

## Saturation and 64-round restoring division

For d>0, write N=high*W+low. If high>=d, then N/d>=W and the generic C result
saturates to M. The HIA source makes this test before calling its private
divider. If high<d, the exact quotient fits u64.

The private function starts q=0, r=high and consumes the 64 low-word bits from
bit 63 down to bit 0. After k bits, it maintains

    high*2^k + prefix_k(low) = q*d + r,
    0 <= r < d,
    0 <= q < 2^k.

For the next bit e, the exact candidate is t=2*r+e. Since r<d,
0<=t<2*d<2*W. Only one subtraction of d can be needed.

The critical case is a 65-bit candidate. The implementation saves r>>63 before
doubling, computes candidate=wrap64(2*r+e), and takes a quotient bit when either
the saved carry is nonzero or candidate>=d.

If the carry is zero, candidate=t and the ordinary comparison is exact.
If the carry is one, t>=W>d, so subtraction is mandatory. In that case

    wrap64(candidate-d) = t-d,

because 0<=t-d<d<W. The wrapped subtraction therefore retains the exact
remainder. The source must not discard the saved carry and compare only the
wrapped candidate.

Each round appends the selected quotient bit. The prefix bound guarantees that
the quotient's doubling and optional increment fit u64. At k=64 the invariant
gives the exact N/d quotient and a remainder below d.

The index is tested for positivity before decrementing, so checked shift
indices are exactly 63 through 0. The other shifts are fixed 32 and 63.
The loop runs exactly 64 rounds; maximum call depth is three, through a public
macro adapter, the base entry, and the private divider. There is no recursion.

## Source and author validation

The module contains 4 functions and 19 blocks. The generated ABI separately
counts assignment operations, block terminators and their total, avoiding an
ambiguous instruction-count convention.

`tools/author_linux_muladd_div_v1.py` exposes:

- generate(variant="correct") -> exact HIA bytes;
- validate(raw) -> complete-template and typed-structure checks;
- contract(raw) -> the correct subject's ABI only;
- source_lock() -> exact unchanged-original bindings.

The validator first requires exact membership in four complete byte templates:
the correct source and three declared one-line variants. It then checks
nonempty identifiers, function-wide unique block parameters and SSA values,
block-local typed operands, CFG edge arities/types, internal call signatures,
all-block reachability, and an acyclic function-call graph. Template generation
does not call validation, so the check is not recursive or self-approving.

Every incoming edge and argument binding is fixed by the complete template.
This is an intentionally closed source checker, not a claim to prove arbitrary
HIA programs. The author includes 20 structural negative controls, including
domain-guard bypasses, equality changes, high/low and remainder parameter
misbindings, an empty operand, a duplicate definition, and a combined pair of
undeclared changes. contract rejects each incorrect template.

Pure Python integer checks exercise limb reconstruction and every restoring
prefix invariant against independent unbounded integer multiplication and
division. Those checks do not interpret HIA, compile a target or invoke a
native routine. The separate native differential campaign and saved replay
results are recorded below.

## Three single-site controls

| Variant | Target and arguments | Correct | Wrong |
| --- | --- | ---: | ---: |
| drop-add-carry | base(M,1,1,2) | 9223372036854775808 | 0 |
| drop-remainder-carry | base(M,M,0,M) | 18446744073709551615 | 0 |
| roundup-drop-addend | roundup(1,1,2) | 1 | 0 |

drop-add-carry changes the high-word increment's addend from one to zero.
Its witness has exact numerator W, while the corrupted word pair is zero.

drop-remainder-carry changes only the carry predicate to false. Its witness
has high=M-1, low=1 and positive divisor M, so it reaches the private divider.
The correct quotient is M. Ignoring the carry keeps every selected quotient
bit zero; the corrupted result is zero.

roundup-drop-addend changes the computed addend to zero. For (1,1,2), the
correct numerator is two and the corrupted numerator is one.

Each control changes exactly one HIA source line. Other source bytes and the
export declarations remain identical.

## Workspace provenance and retained failures

The authoring workspace is an independent fixed-input snapshot bound to
HeptaKernel base e9b680f0c96466f6cf9bde09fb5b20ea61105da3. It has no .git
directory and is not described as a complete clone. The 41 shared baseline
files were copied only after their bytes matched fixed-tree Git blob
identities; the four upstream Linux files were separately bound to their
fixed commit and checked byte for byte.

The initial public fetch timed out. Two subsequent clone attempts encountered
a missing promisor object for
toolchains/hia-wide-memory-v1/generated-input/authoring-source.txt.
The original empty repository, retained failure reports and process records were preserved. No source
repository object store, index or ref was modified to repair those failures.
This source authoring phase did not run compiler, native target or guest code.

## Completed native qualification

The successful campaign is the original durable job
`1a2c26743e9-49c7-177f2`, with exit code 0 and complete retained output.
Its full report has 99,509 bytes and SHA-256
`e9da114d16d986a4c607bcb28ad8b6fcc8a4ef0a7b07c7cfc2521fbb10c64c49`.
It reuses the previously completed correct build, whose report has 8,334
bytes and SHA-256
`edd9458a7e7f2a26665d44e98e0cfd6ea836bf166bec7e38dd778ffae9ba1994`.

| Correct implementation export | Actual cases |
| --- | ---: |
| Multiply, add, then divide | 5,371 |
| Multiply then divide | 2,220 |
| Multiply then divide, rounding upward | 2,222 |
| Total correct-implementation cases | 9,813 |

| Exact independent classification | Actual correct cases |
| --- | ---: |
| Exact representable maximum | 330 |
| Saturated maximum | 2,154 |
| Zero quotient with a positive divisor | 1,058 |
| Other finite quotient | 5,783 |
| Adapter refusal of a zero divisor | 488 |

The correct run enters the original algorithm 9,325 times. All 488 zero-divisor
cases invoke the host wrapper and getter but never enter the undefined
original division path. The three incorrect HIA witnesses each pair with one
admitted original call. Across correct and incorrect subjects there are
9,816 actual HIA calls, 9,816 C-wrapper calls, 9,816 immediately adjacent
observation-getter calls, and 9,328 original-algorithm entries.

The 29,448 total native entries have 58,896 separate attempt/return records.
Every record binds the complete scalar arguments, export, phase, ordering
and returned value. Loaded HIA and C text is checked against the actual ELF
before and after the campaign. These scalar adapters have no input/output
buffers or buffer-guard claims.

The C compilation uses exactly 15 retained dependencies, verified from the
actual GCC dependency output: four unchanged original Linux files, ten
explicit host headers, and the wrapper. It exports the three reference
wrappers and their observation getter. The getter's low word records entry;
its high word is fixed at zero. There is no warning-request counter and no
claim about kernel warning output or concurrent use.

The successful correct build performs two subject compilations and one
admission-gate compilation. The native campaign reuses that correct build
and compiles the three wrong implementations, each with two subject
compilations and one admission-gate compilation, plus the original-C
reference. Its final stdout also contains a saved-verifier summary with
zero new calls; those zeros describe that final verifier, not the preceding
native campaign.

### Static stack results

The existing 65,536-byte policy limit and reserve rules remain unchanged.
Each incorrect build is checked independently; these are the correct build's
three public paths.

| Export | Body peak bytes | Peak including entry | Required policy bytes |
| --- | ---: | ---: | ---: |
| Multiply/add/divide | 2,968 | 2,976 | 13,024 |
| Multiply/divide | 3,736 | 3,744 | 15,328 |
| Multiply/divide round up | 3,768 | 3,776 | 15,424 |

The correct object contains 4,408 text bytes and 992 metadata bytes.
These are standalone component bounds; integrating a component into a
larger call graph requires that graph's own bound.

## Independent saved-result replays and reader correction

Producer job `1a2c2785589-49c7-17a7d` and independent root job
`1a2c278da03-49c7-17a8c` both finish with exit code 0 and complete logs.
Each replay verifies all saved observations, the 15 actual C dependencies,
four original/incorrect static builds and 12 public export paths. Each
rejects 70 malformed-record controls and four attempted target-execution
probes. New HIA, C-wrapper, getter, compiler and target-library calls are
all zero. Four pinned static decoder processes run; they decode saved
bytes and do not execute target code.

The complete root replay report has 101,708 bytes and SHA-256
`28c51256484002d28c7a3ed24b66f489d62499491af57cee77621bd188d381ad`.
Both malformed-control outputs have 208,362 bytes and SHA-256
`f2ca130ff1084fb1785eb06c54c4c918944ce86f1d649d21969beafc1efe3c5d`.

The first producer and root replay attempts fail in the reader, after the
native campaign had passed: a JSON comparison helper received Python sets
while checking three classification keys. Both failed jobs and complete
logs are retained. The corrected reader changes exactly that one comparison
to sorted lists of the same unique keys; it adds no source-validation
exception and changes no native observation.

The original 18,818-byte reader
(`f25bfd998427af3b3c101282924fbfd6b585a6ad2acecd29cdea2c131798d217`)
and original Make file remain unchanged in the qualification workspace.
The corrected 18,824-byte reader
(`f44c8e4ddc8f6ab2a50d0bfa1064bff2e1e2277fb287da3dead777d1c985c565`)
runs under the distinct historical path
`tests/replay_linux_muladd_div_v1_r2.py`, with a separately recorded Make
entry. The two successful replays still check the original 74 source-input
identities and their complete snapshots. Native reports are never rewritten.

The published canonical reader `tests/replay_linux_muladd_div_v1.py` uses
those corrected bytes. The evidence retains both historical paths, the
single-line diff, the original failures, complete process receipts and the
exact old/new byte identities. This publication staging is separate from
the original native workspace.

## Preserved build and input-recovery history

The first correct-build attempt compiles the subject twice but fails before
the admission-gate compilation because the required prelink24 source is
missing. After that original fixed input is supplied, the second correct
build completes. Its original compiler streams and the failed attempt
remain retained.

The first native attempt fails at import before compilation or target
execution. A subsequent fixed-input audit finds four absent files and
70 matching files, with no modified extant inputs. The four original
files are restored from their fixed Git identities; all 74 inputs then
match the frozen preflight. The second native attempt fails during the
unchanged compiler-qualification check because two shared qualification
source files are absent.

A separate read-only audit checks 35 required shared-profile inputs.
Only the two absent original files are restored, byte for byte, from the
already verified reciprocal-division evidence archive. All 35 then match,
and the original qualification function returns the same qualification as
the correct build. No compiler binary, validator, threshold, existing
source or native report is changed by this recovery. Its reports, original
missing-input observations, fixed-byte acquisitions and actual terminal
receipts are retained. The successful native campaign is the third attempt.
The cause of the missing files is not established.

The full retained material is indexed under
`validation/native-linux-muladd-div-v1-20261228/`. Its manifest binds
original source, objects, libraries, full process receipts, actual
observations, failed attempts, corrected readers and both successful
saved replays.

## Public commands

From a checkout with the documented fixed toolchain prerequisites:

```sh
make -f tools/linux_muladd_div_v1.mk check-native-linux-muladd-div-v1
make -f tools/linux_muladd_div_v1.mk native-linux-muladd-div-v1 \
  HIA_CORE_COMPILER=/absolute/path/to/core/compiler \
  HIA_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint/profile \
  MULADD_DIV_BUILD_REPORT=/absolute/path/to/correct-build/report.json \
  MULADD_DIV_OUTPUT=/absolute/path/to/new-native-output
make -f tools/linux_muladd_div_v1.mk verify-native-linux-muladd-div-v1 \
  MULADD_DIV_SAVED_REPORT=/absolute/path/to/native-output/report.json \
  MULADD_DIV_REPLAY_OUTPUT=/absolute/path/to/new-replay-output
```

Native qualification requires an explicitly supplied complete correct-build
report. Saved replay reads the report's original fixed paths and identities;
it does not silently relocate an old run or execute its target again.
