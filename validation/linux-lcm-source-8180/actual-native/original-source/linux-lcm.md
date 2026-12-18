# Linux lcm and lcm_not_zero

This source component supplies two Linux unsigned-long numeric operations under
the existing x86-64 LP64 HIA profile. It was selected after inspecting the complete
current src, compatibility, tests, docs and validation directory inventories at
a43fcaae18194b718ebb8ac2f48f1735a54db482. No LCM-named component was present;
the existing GCD source exports only gcd. The existing bitmap predicate component
and its recorded30330 attempts/30282 returns/48 expected traps are retained and
are not reimplemented.

## Delivered behavior

- lcm returnszero when an operand iszero. For positive operands it divides
  left by the exact GCD, then multiplies by right modulo2^64.
- lcm_not_zero keeps the original lcm-result check and b ?: a fallback.
  Exactly-one-zero therefore returns the other complete word; both-zero returnszero.
- Mathematical overflow follows the unsigned Linux result. No saturation,
  additional refusal status or unsigned32 truncation is introduced.

Both exports have signature (u64,u64)->u64, trap effect8 and two machine
argument words. They have no pointer/view preconditions, imports or memory
operations. A private GCD helper preserves the entire existing function body
byte forbyte after changing only its declaration name. Its existing mathematical
source proof is reused; no historical native qualification is invented.

The complete fixed Linux lcm.c/lcm.h/gcd.c/gcd.h files, source relationship,
reference-name/storage transformations, ABI and new source proof are retained.
The source proof explains why a nonzero-input LCM cannot wrap exactly tozero:
its lowest set-bit index is max(v2(a),v2(b)), at most63.

## Independently checkable finite fixture

| Group | Ordered input pairs |
| --- | ---: |
| All values0..255 against each other |65536 |
|190 exact word-edge values against each other |36100 |
| Odd factors1..31 with fitting common shifts0..63 |15445 |
| Consecutive words descending from MAX |1024 |
| Fixed64-bit XOR/shift sequence |4096 |
| Total |122201 |

Each pair calls both exports, giving244402 planned native returns. The fixture
compares against the complete pinned Linux numeric bodies and an independent
Euclidean-GCD oracle using an exact unsigned128 a*b before division. All65536
small pairs additionally use an ascending-multiples oracle with no GCD formula.

The fixture counts expected overflows, zero pairs, exact group sizes, reference
checks and all native attempts/returns. It prints one deterministic JSON line
only after every check succeeds. Explicit checks remain enabled with NDEBUG.
A mismatch exits1 with the operation, inputs and differing values. The result
fingerprint binds case order and actual return words; it is not described as a
cryptographic custody digest.

The author ran only an independent JavaScript BigInt data calculation and
complete text/hash relations. It predicts21608 mathematical overflows,
890 zero-operand pairs,2 both-zero pairs,69597 coprime pairs and a maximum54
Euclidean remainder steps. Seven explicit wrong formulas have distinguishing
finite witnesses. The future expected stdout is clearly stored as a prediction.

## Current qualification

The HIA source, ABI, exact original relations and future C fixture are complete.
Compiler/parser acceptance, object bytes, native C ABI behavior and runtime
integration are still unobserved for this component. This package includes no
compiler/native invocation method and starts none. Its C fixture requires
GNU C11 on x86-64 LP64, including unsigned __int128 and the original GNU
omitted-middle conditional.

A subsequent concrete observation must bind the exact source/reference/object,
preserve original command streams and terminal ownership, check the complete
metadata and linked HIA bytes, and retain any actual failure. Existing kernel,
MM, guest and other stopped workflows are outside this component.
