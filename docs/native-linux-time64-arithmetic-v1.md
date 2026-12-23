# Linux time64 checked arithmetic, ordinary V1 source

The [shared native harness](native-linux-time64-native.md) now compiles this
component twice with identical 10,936-byte objects, admits its closed ordinary
graph, and checks all three complete export stacks. Its 2,415 independent cases
run at two root alignments: 4,830 actual calls, 1,001,665 complete root/guard bytes
compared, and an execution-free saved replay of every return. The maximum
standalone stack requirement is 15,232 bytes under the unchanged 65,536-byte
policy. These results qualify the checked adapter described here, not unchecked
overflow behavior, clock syscalls or default-runtime adoption.

This component adapts `set_normalized_timespec64`, `timespec64_add`, and
`timespec64_sub` from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete pinned source bytes
already reside in `tests/linux_reference/time64_locked`; the new source lock
records `include/linux/time64.h`, `include/vdso/time64.h`, and
`kernel/time/time.c`. It does not modify the separate time64 values component.

## Interface

| Export | Parameters, in order | Flat register words | Result |
| --- | --- | ---: | --- |
| `native_linux_set_normalized_timespec64_v1` | `seconds:u64, nanoseconds:u64, output:mutbuf` | 4 | status; output16 |
| `native_linux_timespec64_add_v1` | `lhs:readbuf, rhs:readbuf, output:mutbuf` | 6 | status; output16 |
| `native_linux_timespec64_sub_v1` | `lhs:readbuf, rhs:readbuf, output:mutbuf` | 6 | status; output16 |

Every view has exactly 16 bytes, including the output. Seconds occupy bytes
0–7 and nanoseconds bytes 8–15, both signed64 little-endian two's-complement.
HIA carries those exact bit patterns through `u64`, without narrowing or
signed negation. Both input fields accept the full signed64 range, including
negative and noncanonical nanoseconds. Successful output has nanoseconds
in `0..999999999`; negative time is represented by its earlier second.

All view lengths are checked before any input load. A shape error returns
`EINVAL`, encoded as u64 `18446744073709551594`. Arithmetic overflow returns
`EOVERFLOW`, encoded as u64 `18446744073709551541`. Success returns zero.
All error paths leave every input and output byte unchanged. No time field is
used as a status: seconds equal to -22 or -75 are valid successful data.

Output must be disjoint from every live input under the unchanged ordinary
Disjoint contract; the two read-only inputs may alias. The compiler does not
insert runtime checks for public pointer aliasing. Views must remain resident,
inputs stable, and output exclusively owned throughout the call. Byte-wise
loads/stores impose no input alignment requirement. Admission-before-write
does not promise atomic publication, concurrent access safety, or physical
fault rollback.

## Exact arithmetic and explicit overflow adapter

Normalization computes

`normalized_sec = sec + floor(nsec / 1000000000)`

`normalized_nsec = nsec - floor(nsec / 1000000000) * 1000000000`.

The final seconds must fit signed64. Addition and subtraction first check
their individual seconds and nanoseconds sums/differences for signed64
representability, then normalize and check the resulting seconds again.
There is no saturation and no successful wraparound.

These refusals are an adapter, not error branches present in Linux's original
unchecked arithmetic. Equivalence is claimed only when all original signed
field operations and normalization seconds fit. In particular, an overflowing
intermediate field is rejected even if a later cancellation could produce a
representable normalized result:

| Operation | Inputs | Adapter behavior |
| --- | --- | --- |
| Normalize | `(INT64_MIN, -1)` | EOVERFLOW; output unchanged |
| Normalize | `(INT64_MAX, 999999999)` | Success; preserves both fields |
| Add | `(INT64_MAX, -1000000000) + (1, 0)` | EOVERFLOW on intermediate seconds |
| Add | `(0, INT64_MAX) + (0, 1)` | EOVERFLOW on intermediate nanoseconds |
| Add | `(INT64_MAX, 999999999) + (0, 1)` | EOVERFLOW during normalization |
| Subtract | `(0, 0) - (0, 1)` | Success: `(-1, 999999999)` |
| Subtract | `(INT64_MIN, INT64_MIN) - itself` | Success: `(0, 0)` |

Unlike the existing `timespec64_add_safe` adapter, these functions accept
negative seconds and noncanonical nanoseconds, and never saturate.
No all-domain equivalence with Linux's unchecked-overflow behavior is claimed.

## Construction and arithmetic argument

The deterministic author creates three exports and four new private arithmetic
helpers. Two complete existing byte-loop storage helpers are adapted from
the pinned `src/linux_dirent64_batch.hepta` by function-name substitution only.
The author verifies the exact inverse substitution and records full identities.
The result is one closed ordinary Disjoint source with nine functions,
39 blocks and 174 instructions, without imports, capacity changes, compiler
edits, native code generation in Python, or altered admission gates.

For nonnegative nanoseconds the private divider consumes all 63 magnitude
bits, shifts 62 through 0. The running remainder is below one billion at each
iteration boundary, so doubling it and adding the next bit stays below two
billion. The quotient and its product with one billion never exceed the
admitted magnitude. Runtime is bounded even for `INT64_MIN` nanoseconds;
Linux's potentially billions-of-iterations normalization loops are not copied.

For negative nanoseconds, `abs_minus_one = UINT64_MAX - raw_nsec` lies in
`0..INT64_MAX`. Dividing this quantity into `(quotient, remainder)` gives
the negative floor quotient `-quotient - 1` and normalized nanoseconds
`999999999 - remainder`. All computations use unsigned wrapping operations;
`INT64_MIN` is never negated as a signed value.

For addition, equal operand signs require the result sign to match; differing
operand signs cannot overflow. For subtraction, differing operand signs
require the result sign to match the left operand; equal operand signs cannot
overflow. The second predicate never implements subtraction by negating its
right operand, so `INT64_MIN - INT64_MIN` succeeds. Normalization uses the
checked-add predicate again before reaching the sole publication block.

## Independent model, corpus and source controls

`tests/linux_time64_arithmetic_v1_reference.py` uses unbounded Python integer
field operations followed by whole-duration `divmod`, not the HIA bit scan or
sign-bit overflow tests. `tests/linux_time64_arithmetic_v1_cases.py` supplies
deterministic boundary and seeded full-word random vectors. Its shared harness
interface is `selected_cases()` returning `{id, entry, args, output_index}`,
with `expected(case)` returning `(status, complete_args_after)`. All three
exports use output index 2.

The model tests cover literal extreme values, the bounded iterative
normalization law, exact intermediate-overflow refusal, duration conservation,
addition commutativity, successful subtraction antisymmetry, shape precedence,
and complete root preservation.

The source tests reuse the existing `HiaText` interpreter without editing it.
They execute the actual new source over the complete corpus, check all argument
bytes and status words, verify no loads on shape refusal and no stores on either
errno, exercise every function, and check signed-fit helpers independently.
Thirteen semantic source mutants have explicit witnesses for flooring, signed
extremes, divider boundaries, intermediate/final overflow, field direction,
shape acceptance and status separation. These mutations are interpreted source
controls, not native mutation executions.

Run the component-owned checks with:

```sh
python3 -I -S -B tools/author_linux_time64_arithmetic_v1.py --check
python3 -I -S -B tests/test_linux_time64_arithmetic_v1_models.py
python3 -I -S -B tests/test_author_linux_time64_arithmetic_v1.py --output build/linux-time64-arithmetic-source
```

The source-control output directory must be fresh. It contains complete source
observations, mutant sources and a scope-labelled report. Its audit blocks native
execution and modifications to the enumerated input files; their complete byte
identities and modes must remain unchanged. It does not claim a snapshot of the
entire concurrently edited repository or a compiler proof.

Native compilation, ordinary admission/linking, guarded host calls and saved
replay are separate evidence produced by the shared native harness. A successful
source test is not native execution. No clock read, timekeeping state, timer,
sleep, scheduling, usercopy, compat layout, syscall route or default-runtime
integration is added. `ns_to_kernel_old_timeval` is deliberately outside this
batch. Full Linux acceptance remains **HOLD**.

## Component-owned validation

The initial component checks executed successfully:

- Deterministic author check: the source, ABI and Linux lock match exactly.
- Independent model: 11 tests over 2,415 corpus vectors.
- Actual HIA source interpretation: 10 tests over the same 2,415 vectors;
  13 semantic mutants produce the expected observable counterexamples.
- Division helper: 197 boundary, single-bit and random magnitudes, with exactly
  63 right shifts each. Signed-fit helpers: 610 boundary/random operation pairs.
- The pinned qualified Disjoint compiler successfully compiled the source twice.
  Both 10,936-byte ELF64 x86-64 relocatable objects are byte-identical, SHA-256
  `92b88e73f9672337181610880eb4da6865cf047904fbc6fbadd75b34ff115720`.

The corpus comprises 511 normalization vectors, 952 additions and 952
subtractions: 1,756 successes, 56 shape refusals and 603 overflow refusals.
These source checks and two compiler invocations do not themselves establish
ordinary object admission, native subject calls, replay or runtime integration;
those results belong to the shared native harness and its separate receipts.
