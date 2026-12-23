# Supplied-value Linux ktime ordering

This independent leaf implements only the three definitions present in the fixed
Linux header: `ktime_compare`, `ktime_after`, and `ktime_before`. It compares two
caller-supplied signed 64-bit time values. It does not obtain a clock value,
convert units, set time, register a timer, or change a syscall or the default
runtime.

## Public scalar contract

| HIA export | Parameters | Result metadata | Canonical raw result |
|---|---|---|---|
| `native_linux_ktime_compare_v1` | two `u64`, codes `[1, 1]` | `u64`, code `1` | `UINT64_MAX` for less, `0` for equal, `1` for greater |
| `native_linux_ktime_after_v1` | two `u64`, codes `[1, 1]` | `bool`, code `5` | exactly `0` or `1` |
| `native_linux_ktime_before_v1` | two `u64`, codes `[1, 1]` | `bool`, code `5` | exactly `0` or `1` |

Each export uses two scalar register words, contract `1`, and effect mask `0`.
There are no imports, views, buffers, memory accesses, allocation, or retained
state. Every pair of raw 64-bit patterns is admitted by the source contract.

A raw argument `x` means `x` when `x < 2^63`, otherwise `x - 2^64`.
Linux returns an `int` from `ktime_compare`. This HIA interface explicitly
sign-extends that mathematical `-1`, `0`, or `1` to a signed 64-bit value and
transports the complete raw `u64` pattern. Thus `UINT64_MAX` is ordinary comparison
data, not an errno. A future observer must retain the entire word. In particular,
`0xffffffff` is not the required encoding of negative one.

The predicates use the existing HIA bool result type. A future raw observer must
check that the complete returned word is exactly `0` or `1` before comparing it
to the independent expectation. It must not use a Boolean conversion or a mask
that could hide unexpected high bits.

## Fixed source and derivation

The Linux reference is `torvalds/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The new source lock references five
complete files at the existing `tests/linux_reference/ktime_units_locked/`
paths. No existing units source or lock is changed. The selected files establish
the three exact function bodies and the `ktime_t -> s64 -> __s64` signed type
chain; they are not claimed as a recursive C preprocessing or build closure.

`include/linux/ktime.h` first tests less, then greater, and returns zero for
equality. Its after and before functions test the result against zero.
`include/linux/types.h` defines `ktime_t` as `s64`. The selected generic type
headers preserve the complete signed 64-bit definition.

The HIA compare function is the complete already published
`ltv_signed_compare_v1` from `src/linux_time64_values_v1.hepta`, Git
`e47232fcc904c97aa5c8feffaf68f7e855a2cfc0`, with only its function name changed to
the new public export. The author checks the whole original file identity and
reverses the complete function back to its original bytes. The two predicates
use the same rank mapping and a direct unsigned strict comparison, with true bool
return metadata. This source lineage does not transfer an object, compiler,
stack, or execution qualification to the new leaf.

## Ordering over the entire input domain

Let `S = 2^63`, `M = 2^64`, and let `s(x)` be the signed interpretation of the raw
word. The source computes `r(x) = (x + S) mod M`.

For `0 <= x < S`, there is no wrap and `r(x) = x + S = s(x) + S`.
For `S <= x < M`, there is exactly one intentional wrap and
`r(x) = x - S = (x - M) + S = s(x) + S`.
These two disjoint intervals exhaust every raw `u64`. Consequently `r` maps the
complete signed interval bijectively and monotonically to `[0, M - 1]`.
Comparing ranks therefore gives the exact signed less/equal/greater relation.

The source never subtracts the two times, so no signed-difference overflow or
half-range precondition exists. `S64_MIN` is an ordinary valid operand. There is
no saturation, absolute-value operation, low-word truncation, or jiffies ring
ordering. Both equal inputs return compare zero and two false predicates,
including equal negative extrema.

## Independent pure verification

The integer reference imports no HIA, author, source interpreter, or loader. It
decodes the raw words to unbounded Python signed integers and directly compares
them. The corpus is deterministic, with unique ordered pairs and unique
entry/argument IDs. It includes a signed boundary grid, every one-bit and
complement stimulus against signed extrema and zero, adjacent raw words,
alternating byte patterns, equal inputs, mixed signs, and literal mathematical
goldens. The main corpus retains the families of duplicate stimuli and has one row per
entry/argument pair. Separate golden and mutant probes are counted as additional
text interpretations.

The separate bounded interpreter parses only this scalar HIA subset: constants,
unsigned wrapping addition, unsigned strict comparisons, typed branches, and
returns. It rejects effects, imports, casts, unknown operations, invalid scalar
contracts, unresolved values, bad branch bindings, cycles, and noncanonical bool
values. It has no machine-code generation, decoder, native loader, or child
process. Semantic mutants are checked by changed interpreted returns against
the independent integer model, not merely by a changed source hash.

Nineteen proposed pure controls cover the complete source/ABI/type locks, full
compare inverse, independent corpus and goldens, every original vector and
reachable block, full-word domain guards, algebraic and relational facts, six
semantic mutants, and typed/source/ABI refusal cases. Counts of actual vectors,
interpreted returns, test outcomes, and read files are to be recorded by the
approved audit. Before that audit these are proposed controls, not a PASS claim.
Invalid Python types or out-of-u64 values are model-caller validation only; the
HIA scalar domain itself contains all raw u64 values.

## Reproduction and qualification boundary

The proposed isolated entry runs `tests/test_linux_ktime_order_v1_models.py`
through the reviewed audit driver with `python3 -I -S -B`, an empty stdin, a new
private output, and write/event restrictions. The audit binds all declared
source bytes and modes before and after, records actual project reads and loaded
modules, saves full test streams and full raw-u64 vector rows, and rejects
subprocess, native-loading, socket, and forbidden writes. The exact driver and
request are review artifacts outside the repository root.

The author can check a complete source checkout with:

```sh
python3 -I -S -B tools/author_linux_ktime_order_v1.py --root .
```

At source preparation time, new compiler, decoder, gate, subject load, native,
guest, and privileged execution counts are all zero. Source/model interpretation
does not replace those later gates. Existing R7 mixed-result rejection and its
fixed-jiffies bool branch remain unchanged: this new mixed `u64`/`bool` leaf needs
its own exact-source admission design before any later build or execution.
The locked profile capacities and stack rule are not changed, and no existing
shared runner, Make target, or workflow is modified by this source candidate.
