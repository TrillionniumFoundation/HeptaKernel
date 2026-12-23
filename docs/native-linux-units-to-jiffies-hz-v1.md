# LP64 milliseconds and microseconds to jiffies: source candidate

This isolated supplied-value leaf implements the fixed Linux `msecs_to_jiffies`
and `usecs_to_jiffies` value semantics, including their `__` runtime paths,
at upstream commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The candidate contains actual HIA, its deterministic author, an explicit ABI
and source lock, an independent wide-integer reference and corpus, literal
fixtures, a typed bounded source interpreter, and 26 source/model controls.
The original model-only draft is retained as historical preparation. The
reference, corpus, 116 output literals and 24 coefficient literals are unchanged.

No project module, source-control suite, HIA interpreter, compiler, decoder,
gate, native library or guest has been executed for this candidate. The exact
source-only request requires review before it can run. Finite integer and
whole-text preparation checks are recorded separately from execution results.
This forward component is distinct from the published three LP64 reverse
conversions `jiffies_to_msecs/usecs/nsecs`.

## Fixed primary definitions and target

The complete primary files are retained under existing repository source-lock
paths whenever they were already present. Two limits headers are new data paths.
The accompanying lock identifies all 24 files by complete bytes, SHA-256, Git blob
and intended 0644 mode. This is the semantic/type source set, not a Linux
preprocessor or native-tool input closure.

| Definition | Fixed upstream path | Original Git blob |
|---|---|---|
| public inline guards and HZ branches | include/linux/jiffies.h | bbd57061802cd090ee65a1458cda4dbf82058c90 |
| runtime `__` entries and reverse LP64 thresholds | kernel/time/time.c | 079ab34f61db66f9c71eb1ac59c7ee54f40d2839 |
| coefficient generator | kernel/time/timeconst.bc | 7ed0e0fb583137f7137f803e4003ccd5a00ec73c |
| 1000L and 1000000L unit constants | include/vdso/time64.h | b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb |
| non-assembly U64_C suffix | include/asm-generic/int-ll64.h | a248545f1e18ca3919a3971fa2df23ec09194807 |
| LONG_MAX definition | include/vdso/limits.h | 0197888ad0e00b2f853d3f25ffa764f61cca7385 |
| limits include relationship | include/linux/limits.h | 38eb7f6f7e880125ca0afb02f71d4d440b87e8a9 |

The selected target is x86_64 LP64, CONFIG_64BIT, not x86_32 or ILP32.
`int` and `unsigned int` are 32 bits; `long`, `unsigned long` and
`unsigned long long` are 64 bits. The fixed Makefile
`05c5b682ad50889915dcd3dd242e9eb00ae5d4a8` and complete atomic_t documentation
`bee3b1bca9a7b46bcf9911f036c3280e77b4405a` preserve the Linux build/target
evidence. Empty KCFLAGS/KCPPFLAGS and no later conflicting override are the
selected configuration. These are source assumptions, not a claimed C build.

This target matters in two different ways. The original conversion from
unsigned-int milliseconds to signed int interprets bit 31 as the negative
infinite-timeout case. Separately, the L-suffixed positive unit constants promote
unsigned-int arithmetic to 64-bit signed long in the special branches. The latter
expressions must not be narrowed after a sum or multiplication. Their admitted
positive intermediates fit in signed long.

## Proposed public contract

| Export | Inputs | View | Return |
|---|---|---|---|
| native_linux_msecs_to_jiffies_hz_v1 | raw_units:u64, raw_hz:u64 | mutable 8-byte output | u64 status |
| native_linux_usecs_to_jiffies_hz_v1 | raw_units:u64, raw_hz:u64 | mutable 8-byte output | u64 status |

Both inputs normalize to their low 32 bits. The leaf admits HZ from 12 through
12287 inclusive, matching the fixed header's supported profile range. Linux
itself has a compile-time HZ; a later integration must bind the supplied profile
to that configured value. The supplied-HZ and output-shape refusal is an explicit
interface extension, not an assertion about a Linux system call.

The proposed records are parameters [1,1,7], four flattened words, u64 result
code 1, write/trap effect mask 12 and metadata contract 1. There are two exports
and no imports. A future ordinary object is expected to contain
32 + 2 * 320 = 672 bytes of ABI metadata. No object or stack result exists yet.

Admission checks exact output length eight, then normalized HZ >= 12 and
HZ < 12288, before a divider, gcd or output write. A refusal returns raw
18446744073709551594 (-EINVAL) and preserves the entire supplied output.
Success computes the full result and writes exactly eight little-endian bytes,
returning status zero. Byte alignment is permitted by the view contract; no
caller view is retained.

MAX_JIFFY_OFFSET is (LONG_MAX >> 1) - 1 =
4611686018427387902. It is successful output data representing the original
infinite-timeout result. It must not be returned as the status or converted to an
errno.

## Complete value semantics

Let x = low32(raw_units), h = low32(raw_hz), W = 2^64,
J = 2^62 - 2, and U = 1000 for milliseconds or 1000000 for microseconds.

### The reverse threshold is itself a wrapped, narrowed conversion

Set g = gcd(U,h), N = U/g, D = h/g and P = (J*N) mod W.

- Milliseconds threshold: Tm = (((P+D-1) mod W) // D) mod 2^32.
- Microseconds threshold: Tu = (P // D) mod 2^32.

This formula covers the original special reverse branches and the general
LP64 rational branches. The return of each reverse C helper is unsigned int,
so discarding its high 32 bits is required. Using an unbounded J*U/h threshold,
or comparing against J directly, changes the original result.

For example, Tm is zero at HZ 4000, 8192 and 12287. Zero milliseconds returns
zero, but one millisecond is beyond this actual threshold and produces J.
This unusual result is part of the pinned implementation.

### Milliseconds

After admission, if x >= 2^31, produce J. Otherwise:

1. If h <= 1000 and 1000 is divisible by h, let F=1000/h and produce
   (x+F-1)//F using the original positive 64-bit long arithmetic.
2. If h > 1000, compare x > Tm and produce J when true.
3. If h > 1000 and h is divisible by 1000, produce x*(h/1000), with no u32
   intermediate narrowing.
4. All other profiles use the exact fixed-point expression below.

The threshold comparison is strict. It is absent when h <= 1000. In particular,
the HZ=17 high-positive witness remains admitted even though x is greater than
the narrowed reverse threshold.

### Microseconds

After admission, compare x > Tu and produce J when true. There is no signed-int
negative check for this family. If 1000000 is divisible by h, let F=1000000/h
and produce (x+F-1)//F with 64-bit long intermediates. Otherwise use the exact
fixed-point expression.

Consequently x=2147483648 at HZ=1000 remains an ordinary microsecond input and
produces 2147484, while the same normalized input in the millisecond family
produces J.

### Public inline and __ runtime paths agree

The public constant-expression path and its `__` runtime function apply the
same family-specific guard and then the same private HZ branch. The two proposed
exports therefore represent both value paths. They do not model the compiler's
constant-folding choice as a separate runtime feature.

## Exact fixed-point coefficients

The generator chooses the least nonnegative s such that

    ceil(2^s * h / U) >= 2^31.

It sets M = ceil(2^s*h/U), d = U/gcd(h,U) and
A = floor(2^s*(d-1)/d). The result is

    ((M*x+A) mod 2^64) >> s.

The generated constants carry the original U64_C suffix, hence unsigned
64-bit multiplication/addition semantics are retained.

The independent Python reference obtains the first s without copying the BC
search loop:

    s = bit_length(floor(((2^31-1)*U)/h))

This follows because ceil(2^s*h/U) >= 2^31 is equivalent to
2^s > floor(((2^31-1)*U)/h). It obtains the adjustment through the exact identity

    A = 2^s - ceil(2^s/d).

The literal preparation instead used the original increasing-s search and a
wide-integer product for A. The two derivations remain separate; the reference
does not import an author, HIA file, generated header or interpreter.

### Two fixed-point deviation boundaries

| Family | HZ | Input | Fixed Linux result | Ideal ceil(x*HZ/U) | Original guard |
|---|---:|---:|---:|---:|---|
| milliseconds | 17 | 2147483646 | 36507222 | 36507222 | admitted |
| milliseconds | 17 | 2147483647 | 36507223 | 36507222 | admitted |
| milliseconds | 17 | 2147483648 | 4611686018427387902 | 36507223 | normalized signed-int guard |
| microseconds | 2027 | 3369016279 | 6828996 | 6828996 | admitted |
| microseconds | 2027 | 3369016280 | 6828997 | 6828996 | equal to actual reverse threshold |
| microseconds | 2027 | 3369016281 | 4611686018427387902 | 6828997 | strict reverse-threshold guard |

For HZ 17 milliseconds, (M,A,s) is
(2336462210,137301514518,37). For HZ 2027 microseconds it is
(2228710070,1099510528264,40). The source generator's broad comment about
ideal rounding is not substituted for these executable expressions.

Root's independent finite endpoint calculation is retained separately as
actual Git 91579b4ea711eeb46b843f91aa4e7cbe5dfffc59. It covers all 12,276
profiles in both families and reports 2,376 millisecond profiles and 26
microsecond profiles whose admitted upper endpoint differs from ideal ceiling.
It reports no admitted fixed-point accumulator overflow. This is independent
BigInt arithmetic evidence, not project/source/native qualification.

### LP64 promotion witnesses

| HZ | Millisecond input | Correct 64-bit long product | Incorrect narrowed-u32 product |
|---:|---:|---:|---:|
| 5000 | 2147483647 | 10737418235 | 2147483643 |
| 7000 | 613566757 | 4294967299 | 3 |
| 10000 | 1717986919 | 17179869190 | 6 |

All three are admitted by the actual millisecond guards. Their high bits are
required output data.

## Corpus and literals

The planned deterministic corpus has 52,473 rows: 26,225 millisecond and 26,248
microsecond rows. The count is an independent static-loop census; the Python
corpus has not been executed. Each family includes all 12,276 HZ profiles at
input one and at its admitted upper endpoint, a 45-profile raw-word grid,
threshold neighbors, high-bit aliases for both inputs, invalid profiles,
six wrong output shapes, selected fixed-point/promotion witnesses and 256
deterministic seeded rows. Names and repeated stimuli are retained.

The two data-only literal fixtures contain 116 complete output/status tuples
and 24 generated-coefficient/reverse-threshold tuples. All large integers are
decimal source literals or decimal JSON strings; none passes through a JSON
floating-point rewrite. The source controls parse these fixtures as literal AST
values without importing or executing their data files.

## Actual HIA and complete parent derivation

The generated module has five functions, 38 blocks and 196 HIA instructions.
The two public signatures each accept two raw u64 values and one mutable
eight-byte output view: four flattened ABI words, u64 status result, effects
write/trap. The shared private converter accepts four u64 values and the view:
six flattened words. Two scalar-only private helpers implement positive GCD
and unsigned 64-bit-by-positive-u32 division.

The complete GCD and divider bodies come from pinned HIA
`66c33fef78d1fc1949d931f386ec3ebab6e45eb2`. Only their private-name prefix
changes. The parent publication and invalid-return blocks remain byte-identical.
Replacing the entire new public/converter prefix with the retained old prefix
and reversing the two helper names restores the complete 10,396-byte parent.
The author checks this whole-module inverse while deriving the new source.
The full parent HIA, author and typed interpreter are retained as read-only data
fixtures; none of those fixtures is imported or executed.

Shape admission runs before normalization, and both HZ bounds precede GCD,
division and stores. Millisecond bit31 saturation also precedes arithmetic.
Every successful path reaches one publication block containing exactly eight
byte stores. All refusal paths return the supplied-interface EINVAL word while
preserving the full output allocation. J is successful output data.

The coefficient loop advances a power-of-two scale and compares
`scale * HZ > (2^31 - 1) * unit`. This is exactly the first BC shift for which
the ceiling multiplier reaches 2^31. It performs no divider call on the search
back edge. After selecting the shift, two divisions compute M and the safe
adjustment complement:

```text
M = (scale * HZ + unit - 1) // unit
A = scale - (scale + unit/gcd(unit,HZ) - 1) // (unit/gcd(unit,HZ))
```

The selected shift is 28 through 48. The multiplier numerator is below 2^52.
The safe adjustment numerator is below 2^64. In 57 admitted profile/unit pairs,
the original BC arbitrary-precision product used for A exceeds 2^64; the
equivalent complement formula avoids introducing a wrapped-product error.
Reverse-threshold multiplication and its millisecond bias deliberately retain
the original u64 wrapping semantics before division and u32 narrowing.

## Typed interpretation and planned controls

The interpreter is derived from complete parent
`e7c0030b1d7ea41e99f450ff192151956df927ff` by 17 explicit substitutions.
The complete instruction semantics and five unchanged parser/value helpers
are retained. Its exact call graph is two public functions to the converter,
then GCD/divider; it rejects imports, unexpected functions, invalid effects,
mismatched edge and call types, duplicate SSA, malformed annotations,
unreachable blocks and missing terminals. Arithmetic uses unsigned word
operations from the actual HIA text.

The original division loop has exactly 64 rounds, at most 1,096 instructions
and 195 blocks per invocation. GCD retains the original 4,096-instruction and
512-block limits. A public path uses at most five sequential divisions,
at most 49 coefficient-search visits, and three active interpreter frames.
The reviewed conservative source-text bounds are:

```text
instructions: 196 + 48*8 + 4096 + 5*1096 = 10156 < 16384
blocks:       38 + 48*2 + 512 + 5*195 = 1621 < 2048
```

These bounds constrain pure text interpretation. They confer no compiled
machine-stack qualification.

The 26 planned methods cover all 52,473 corpus rows, 116 literals at eight
offsets (928 observations), 24 literal coefficient/threshold rows, all 24,552
BC profile/unit pairs, and all admitted upper endpoints. Additional controls
retain 90 complete GCD traces, 81 complete division traces, 24 actual typed-HIA
semantic mutants and 24 parser refusals. The semantic mutants include wrong
fixed-point rounding, unsafe adjustment multiplication, LP64 narrowing,
incorrect strict thresholds, wrong input normalization and bounded loop faults.

Every public observation retains the complete allocation before and after,
including 32-byte guards and a zero-through-seven-byte view offset. The
independent reference determines expected status and all eight output bytes.
Actual helper arguments, remainders, coefficient values, store order,
instruction counts and frame depth are checked separately. Observation-tamper
controls ensure a matching return alone does not admit a changed guard,
missing store, altered coefficient or invalid helper trace. Invalid shape/HZ
instruction totals and absence of helper calls are explicit controls.

The exact source-only auditor binds all source bytes and modes before and
after, records actual local imports and reads, blocks machine/process/network
execution, and retains complete stdout/stderr plus the original observation
lists as JSONL. Its finalized input count and actual outcome belong to the
reviewed request and resulting report, not to this unexecuted description.

## Source bindings and remaining integration

The author binds 28 complete input files: 24 Linux primary/type definitions,
the existing Disjoint profile lock, and three complete parent data fixtures.
One object's two ordinary export records imply 32 + 320*2 = 672 metadata
bytes. The ABI also retains a `linux_reference` alias exactly equal to the
top-level Linux commit/source-lock pair. These are source expectations;
there is no new compiled object, decoder result, gate acceptance or native call.

Root's independent arithmetic reviews
`91579b4ea711eeb46b843f91aa4e7cbe5dfffc59` and
`bf6070e5c92cc5a5de541cddf581b297d58e523e` are included as original review
texts. They validate fixed-point endpoints, all 116 literals and 24 coefficient
rows, and the safe adjustment identity; they do not replace source execution.

Shared native/static adapters, Make fragments, workflow filters, existing
reverse components and qualification records are unchanged. Runtime integration
and full Linux acceptance remain incomplete. Any ordinary compiled/native
stage requires its own explicit source closure and reviewed execution scope.
