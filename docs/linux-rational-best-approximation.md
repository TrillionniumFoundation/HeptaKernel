# HIA rational approximation: frozen LP64 source

The HIA candidate translates the complete control flow of pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`lib/math/rational.c:rational_best_approximation`. **This checkpoint contains
frozen source and a finite validation plan; it has not been compiled or executed.**
The execution environment reported offline before either subject stage began.

## Interface and exact scope

`native_linux_rational_best_approximation(output:mutbuf, n:u64, d:u64,
max_n:u64, max_d:u64) -> u32` uses six LP64 machine argument words. A successful
call writes a little-endian numerator at bytes 0–7 and denominator at bytes 8–15,
then returns 0. Extra view capacity remains unchanged. A view shorter than
16 bytes returns 2 before backing access or arithmetic division. Success requires
an exclusive writable view with valid backing.

All four scalar inputs retain their complete u64 domains. Input denominator zero
returns the original initialized pair 1/0. Zero bounds keep the original
algorithm's behavior. The checked division/remainder sites are dominated by
nonzero-divisor branches. Products, additions, bound subtractions, twice-term
selection and tie products use explicit modulo-`2^64` arithmetic, as in the
original LP64 unsigned-long implementation. The Euclidean remainder decreases
until zero unless the bound selection terminates sooner.

This adapter has one contiguous borrowed output, while the original C interface
has two output pointers. Its output layout, ownership and extra refusal result
are explicit; it is not claimed to be the original raw C ABI or to support
overlapping output pointer behavior.

## Unsigned compatibility and mathematical optimality

The complete u64 scalar translation and finite mathematical checks are separate
claims. The fixed Linux function itself does not establish a global
unbounded-arithmetic best-fraction theorem.

For example, with `n=1`, `d=ULONG_MAX`, `max_n=1` and
`max_d=ULONG_MAX-1`, the source reaches `t=ULONG_MAX-1`. Its
`2u*t` wraps to `ULONG_MAX-3`, selecting 0/1. The exact real-number error
of 1/(ULONG_MAX-1) is smaller. The HIA source deliberately preserves the fixed
unsigned behavior. The fixture names this as a wrap-compatibility control.
Likewise, (0, 5, ULONG_MAX, 0) follows the original result ULONG_MAX/1, and
(0, 0, 0, 0) follows 1/0. These are source-derived expectations; they are not
native results at this checkpoint.

The independent mathematical oracle enumerates all bounded fractions for
12,784 selected inputs with `n <= 65535`, `1 <= d <= 65535`,
`max_n <= 31` and `1 <= max_d <= 32`. Exact unsigned 128-bit cross-products
compare absolute rational errors without reimplementing continued fractions.
It admits all equal-error ties. The fixed Linux reference separately requires
the exact output pair. There are 517,638 planned candidate-fraction comparisons.
No mathematical optimum assertion is made for the wide-input compatibility
matrix or degenerate denominator/bound cases.

## Finite fixture

The planned fixture contains 25,872 scalar tuples, each tested at three output
placements: immediately after a leading guard, immediately before a trailing
guard, and an unaligned offset. It retains all eight original Linux KUnit
parameter records unchanged and checks their expected pairs.

| Matrix | Scalar tuples |
| --- | ---: |
| Pinned KUnit records | 8 |
| n=0..15, d=1..15, both caps=1..7 | 11,760 |
| Ten full-width/zero edges in each input position | 10,000 |
| Fixed-seed, explicitly sequenced unsigned random inputs | 4,096 |
| Long Euclidean/Fibonacci and named compatibility inputs | 8 |
| Total | 25,872 |

This gives 77,616 successful candidate calls. There are 384 valid-backing short
views and 128 explicit NULL/PROT_NONE short-view refusal probes, for 78,128 total
candidate calls. The invalid-backing probes are low-level FFI refusal checks;
they are not evidence of legal positive borrowed views. The fixture compares
the entire writable backing after every valid-view call: 78,000 page lengths,
or 319,488,000 cumulative bytes for a 4,096-byte page.

The standalone C reference retains the complete original function body and only
changes its name and storage class. Its unsigned-long `min` binding evaluates
both arguments once and uses the original comparison/tie semantics. All fixed
upstream files, original KUnit records and the complete reference relation are
retained. No Linux generator or live device operation is part of this test.

## Compilation and execution status

The two-compile method changes four exact contexts in the already retained
OR/XOR method: source path, source identity, report schema and output basename.
The original compiler pin, read/stability checks, environment, time/resource
limits, stream custody, equality check and failure handling are unchanged.
Both complete forward and inverse relations are saved.

Before actual compilation, ROOT must read the frozen source/method and a fresh
physical preflight must establish the current executor, compiler and task bytes.
A native invocation method can only be frozen after the compiled object's full
identity exists. The current counts are **planned fixture counts**, not observed
passes. HIA parse/lowering, actual object metadata, linked text, native execution
and any kernel caller remain unqualified.
