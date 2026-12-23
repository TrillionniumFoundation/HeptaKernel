# Supplied-value Linux ktime unit conversions

This source-stage component implements two scalar conversions from an already
supplied signed nanosecond value. It does not read a clock or implement a syscall.

| Export | Input and output | Divisor |
| --- | --- | --- |
| native_linux_ktime_to_us_v1 | One raw u64 encoding of s64 nanoseconds; one raw u64 encoding of the s64 quotient | 1,000 |
| native_linux_ktime_to_ms_v1 | One raw u64 encoding of s64 nanoseconds; one raw u64 encoding of the s64 quotient | 1,000,000 |

Every raw 64-bit input is accepted, including the encoding of S64_MIN. Negative
outputs are time data. A word equal to an errno encoding is not an error return.
Both divisions truncate toward zero. They do not round downward or saturate.

## Pinned Linux semantics

The complete selected upstream files are retained under
tests/linux_reference/ktime_units_locked and fixed by
compatibility/native-linux-ktime-units-v1-linux-source-lock.json. Every file has
its original Git blob, SHA256, length and mode, at Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

The selection is CONFIG_64BIT=y, x86-64 LP64, BITS_PER_LONG=64. The 64-bit
ktime_divns branch in include/linux/ktime.h returns the signed expression kt/div
after checking that the divisor is not negative. The two public Linux helpers
supply NSEC_PER_USEC and NSEC_PER_MSEC. include/vdso/time64.h fixes those constants
to 1000L and 1000000L. include/linux/types.h defines ktime_t as s64. Complete
selected integer-type and bits-per-long headers retain the type/word-size basis.

The lock captures whole semantic/type/word-size files. It is not a claim to a
recursive Linux preprocessor or C-build input closure. No C program is compiled
or executed by these source checks. The 32-bit and x32 configurations are outside
this component's selected contract.

## HIA arithmetic and full helper inverse

The profile is the existing hepta.hia.program.disjoint.v1 with two exports,
one scalar register word per export, result code 1, effect mask 8 (trap), and
metadata contract 1. There are no imports, buffers, allocations, writes, clock
reads, or persistent state. The profile and compiler capacity locks are unchanged.

The exact src/linux_calendar64_values_v1.hepta parent is retained. Each of its
two derived private division helpers restores the entire original
lcal64_div_100_v1 function byte for byte after reversing precisely four changes:
the function name, 32 iteration bits to 64, and its two divisor literals. The
author rejects any other change. This is a source provenance statement, not a
new compiler or native qualification.

The complete pinned Hepta compiler source files generate_hia_selfhost.py and
hia_selfhost_signed.py are retained with .py.txt suffixes as data. They are never
imported or executed by the author or checks. The original type map identifies
u64 as code 1 and signed integer types separately. For u64 comparisons, the
emitter chooses unsigned conditions. Its wrap operations use full-word
arithmetic, and u64 normalization does not discard high bits. Checked right
shift rejects amounts at least 64. The existing calendar helper and its trap
effect provide the direct HIA syntax precedent.

The new wrappers classify a negative raw input using an unsigned comparison
with 2^63. They form its magnitude as (0-input) modulo 2^64, divide that magnitude
as an unsigned value, then encode the negative result using (0-quotient)
modulo 2^64. In particular, the magnitude of S64_MIN is the representable
unsigned value 2^63; no overflowing signed negation is performed.

## All-input arithmetic argument

The divider consumes exactly the 64 bits of its unsigned input, from index 63
down to index 0. Before each step, let q and r be the quotient and remainder of
the consumed prefix, with 0 <= r < d. Consuming the next bit b forms 2*r+b. This
is at most 2*d-1, so one comparison and at most one subtraction restore a
remainder below d. The corresponding quotient becomes 2*q or 2*q+1.
Both selected divisors are positive and at most 1,000,000; no remainder
intermediate approaches the u64 limit.

After 64 steps, this is the exact nonnegative quotient of the input magnitude.
The public magnitude is at most 2^63. Restoring the input sign therefore yields
the signed quotient toward zero, with n=q*d+r, abs(r)<d, and a nonzero r having
the sign of n. Shift indices are precisely 63 through 0, so the declared trap
effect is conservative for every valid scalar input. No property requires a
representable signed negation of S64_MIN.

## Independent source checks

The independent reference uses unbounded Python integers, signed decoding and
positive integer division; it does not reuse the HIA bit divider. The corpus
includes handwritten extrema and signed rounding boundaries, neighbors of
multiples of both divisors, powers of two with adjacent values, and 512
deterministic full-word generated inputs. Each distinct word is tested against
both exports.

The bounded interpreter parses the actual generated HIA text, checks block
arguments/types, the closed call graph, scalar signatures, and supported
operations, then evaluates its control flow using Python integers. It is not a
compiler. It has a 10,000-instruction per-public-call ceiling and a bounded call
depth. The audit retains the complete corpus, expected and observed raw words,
interpreter counters, and mutation witnesses.

Controls cover signed quotient/remainder laws, signed monotonicity, the
microsecond-to-millisecond composition, and odd symmetry only where signed
negation is representable. Explicit source mutants include negative floor
rounding, 32-bit division, high-bit loss, incorrect MIN classification, wrong
divisors/providers, lost sign encoding, invalid shift counts, and undeclared
calls. A source/interpreter PASS does not replace compilation, ABI inspection,
prelink admission, native execution, or stack measurement.

## Reproduction and evidence boundary

The pure source entry is tools/author_linux_ktime_units_v1.py. With -I -S -B,
--write generates the HIA, ABI and Linux source lock from the pinned input
files; the default invocation verifies them. The two unittest entry files are
tests/test_linux_ktime_units_v1_models.py and
tests/test_author_linux_ktime_units_v1.py. The evidence driver runs these in one
bounded Python process with an execution audit barrier and retains exact source
inputs, modes, commands, authority and complete stdout/stderr.

The barrier denies subprocess/native-load/OS-execution events before importing
project modules. The source audit reports observed module/read sets and compares
the full declared input set before and after. Compiler-source fixtures are data
only. No test is credited as a native call.

This source stage adds no clock syscall, default-runtime route, physical
ownership handoff, usercopy, timer, privileged action, or guest execution.
ktime_set saturation, ktime deltas/addition overflow domains, and other ktime
operations remain separate work.

## Native compiler integration — 2026-12-23

The ordinary native runner now admits this component as `ktime`. The author
emits adjacent function declarations with exactly one terminating newline.
The original source inserted three additional blank lines between functions;
the locked HIA v1 compiler rejects those newlines after `end`. A retained
compiler comparison observes exit 2 with zero output for the original bytes
and exit 0 with a 4,792-byte ELF for the corrected bytes. Every nonempty source
line and every arithmetic operation is unchanged. The leaf interpreter now
rejects this unsupported layout, and a source regression covers it.

The native adapter preserves all 1,922 original case identities and complete
64-bit arguments: 961 distinct words for each of the two exports. Fresh build
compiles the corrected source twice to identical objects, checks both exact ABI
records and absence of imports/relocations, and executes the unchanged Core
admission gate. Static linking performs no subject load. Complete standalone
stack analysis requires 10,288 bytes for either export under the original
`3 * (body + 8) + 4096 <= 65536` policy.

The retained native campaign performs 1,922 actual HIA calls, reads the entire
u64 result without errno conversion or truth coercion, and matches every case.
The independent saved replay rechecks all observations with zero new compiler,
decoder, library load or subject execution. Seven additional observer controls
reject truncated/sign-coerced results, changed full-word arguments, unexpected
buffer roots and changed original goldens. The source-stage ABI qualification
field continues to describe the author's own source-only activity; native
results live in the separate build/host/replay records.

A separate C reference process compiles the exact pinned 64-bit `ktime_divns`,
`ktime_to_us` and `ktime_to_ms` function bytes, their original signed typedefs,
and original divisor constants. It checks all 1,922 values with undefined-
behavior sanitization enabled. The observation prelude asserts the selected
LP64 representation and uses an abort guard for `WARN_ON`; the condition is
unreachable because both original wrappers supply positive constants. This
checks the selected function semantics, not Linux warning instrumentation or
the complete Linux header-build closure.

Reproduction uses the seventh component of
`.github/workflows/native-linux-time64-values-v1.yml`:

```sh
make -f tools/linux_time64_native.mk test-linux-time64-ktime-source \
  TIME64_NATIVE_WORK=/absolute/fresh/ktime-work
make -f tools/linux_time64_native.mk restore-linux-time64-native-tools \
  TIME64_NATIVE_WORK=/absolute/fresh/ktime-work
make -f tools/linux_time64_native.mk build-linux-time64-native \
  TIME64_NATIVE_COMPONENT=ktime TIME64_NATIVE_WORK=/absolute/fresh/ktime-work
make -f tools/linux_time64_native.mk run-linux-time64-native \
  TIME64_NATIVE_COMPONENT=ktime TIME64_NATIVE_WORK=/absolute/fresh/ktime-work
make -f tools/linux_time64_native.mk verify-linux-time64-native \
  TIME64_NATIVE_COMPONENT=ktime TIME64_NATIVE_WORK=/absolute/fresh/ktime-work
```

The [retained recovery campaign](../validation/native-linux-ktime-units-native-20261223/README.md)
contains only the newly executed results after an executor restart. Earlier
process results whose temporary raw files were lost are not included in its
call counts or archives. Clock acquisition, timekeeping ownership, syscall
copyout, timer delivery and complete-kernel integration remain open.
