# HIA rational approximation: LP64 implementation and validation

The HIA source translates the complete control flow of pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`lib/math/rational.c:rational_best_approximation`. The two actual HIA compilations
produced identical 9,248-byte objects. The first native validation failed an
incorrect zero-bound assumption in the independent mathematical oracle.
**The first failure is retained. The corrected finite native campaign passed.**

## Interface and exact scope

`native_linux_rational_best_approximation(output:mutbuf, n:u64, d:u64,
max_n:u64, max_d:u64) -> u32` uses six LP64 machine argument words. A successful
call writes a little-endian numerator at bytes 0–7 and denominator at bytes 8–15
and returns 0. Extra view capacity remains unchanged. A view shorter than
16 bytes returns 2 before backing access or arithmetic division. Success requires
an exclusive writable view with valid backing.

All four scalar inputs retain their complete u64 domains. Input denominator zero
returns the original initialized pair 1/0. Zero bounds retain the original
algorithm's behavior. Products, sums, bound subtractions, twice-term selection
and tie products explicitly wrap modulo `2^64`, matching LP64 unsigned long.
Checked division/remainder sites have nonzero-divisor branches. The Euclidean
remainder decreases until zero unless the bound selection terminates sooner.

The adapter has one contiguous borrowed output; the original C interface has two
output pointers. The layout, ownership and extra refusal status are explicit.
Original raw C ABI and overlapping-output-pointer equivalence are not claimed.

## Zero upper bounds and mathematical optimality

The full scalar compatibility contract and finite mathematical checks are separate.
The first fixture erroneously admitted `max_n=0` into its bounded-optimality
domain. Pinned Linux can return a positive numerator there. For example,
`(n,d,max_n,max_d)=(1,2,0,2)` produces 1/2. Its numerator exceeds the zero bound.

The first actual native run stopped at the fixture's reference-answer bound
assertion, with exactly `rational fixture: bounded mathematical answer\n` on
stderr. It did not print a failing tuple or final counters. Independent source
analysis of the unchanged sequenced RNG predicts the first such failure at RNG
index 392: `(37148,40767,0,12)` yields 1/12. This tuple is a source-derived
prediction, not a runtime-captured diagnostic.

The correction changes the oracle classification and adds diagnostics. It retains
every original input, all three output placements, all HIA calls, the original
Linux reference, the HIA source and the previously compiled object. All 1,932
ordinary tuples with a zero upper bound still undergo exact Linux/HIA comparison
and an independent closed-form compatibility check:

| Condition, in order | Fixed-Linux output |
| --- | --- |
| Input denominator `d=0` | 1/0 |
| `d>0` and `max_d=0` | `max_n`/1 |
| Otherwise `max_n=0`, and `n=0` or `n>=d` | 0/1 |
| Otherwise `0<n<d`, and wrapped `2*max_d > floor(d/n)` | 1/`max_d` |
| Remaining zero-bound case | 0/1 |

The last two rows follow from the first two convergents: the second numerator is
1, its permitted final coefficient is `max_d`, and the tie product is zero.
Doubling `max_d` retains unsigned 64-bit wrap. This includes results outside
zero bounds and makes no mathematical-optimality assertion about them.

The original mathematical cohort contains 30 zero-bound tuples; nine produce
nonzero numerators. They remain present and are counted as compatibility controls.
Strict mathematical optimality now covers 12,754 selected tuples with
`n <= 65535`, `1 <= d <= 65535`, `1 <= max_n <= 31` and
`1 <= max_d <= 32`. Enumeration compares every allowed fraction using exact
unsigned 128-bit cross-products: 517,173 candidate fractions. Equal-error ties
are accepted; the original Linux body separately fixes the exact pair.

No universal real-arithmetic best-fraction theorem is claimed. For example,
`(1,ULONG_MAX,1,ULONG_MAX-1)` retains the source's twice-term wrap result 0/1,
although 1/(ULONG_MAX-1) has smaller real error. The existing zero-denominator-bound
and zero-input-denominator directed controls also remain unchanged.

## Finite fixture and unchanged inputs

The fixture retains all 25,872 original scalar tuples:

| Matrix | Scalar tuples |
| --- | ---: |
| Pinned KUnit records | 8 |
| n=0..15, d=1..15, both caps=1..7 | 11,760 |
| Ten full-width/zero edges in every input position | 10,000 |
| Fixed-seed, explicitly sequenced unsigned random inputs | 4,096 |
| Long Euclidean/Fibonacci and named compatibility inputs | 8 |
| Total | 25,872 |

The complete original ordinary-input sequence is 827,904 bytes when each tuple
is four little-endian u64 words. Its SHA-256 is
`8d5f7650db0436fb127342995aa6e5b96f0dee689b866df548456158b11111ef`.
The main input-generation block and the HIA/reference/placement part of
`check_case` remain byte-identical in the correction.

The corrected native campaign completed 77,616 successful calls, 384 valid-backing
short views and 128 NULL/PROT_NONE short-view refusal probes: 78,128 total.
Invalid-backing probes are low-level FFI refusals, not successful legal
borrowed-view claims. Whole writable backing comparison covered 78,000 page
lengths, or 319,488,000 bytes at the observed 4,096-byte page. These are observed
corrected-campaign counts; the earlier failed run did not print completed counts.

The corrected native JSON reports 1,031 zero numerator bounds, 1,002 zero
denominator bounds and 101 cases with both bounds zero. Their union is 1,932
independently checked zero-bound cases. The 30 reclassified mathematical-cohort
cases and their nine nonzero results are also counted explicitly.

The C reference retains the complete original Linux body, changing only storage
class and name. Its unsigned-long `min` evaluates arguments once and preserves
comparison/tie semantics. The eight original KUnit records and complete upstream
source relation are retained.

## Observed execution and retained failure

The frozen compiler produced the same complete ELF object twice:
`4444eff9dc81bc2269cfb68ad4d94cb774d404b8`. Both compiler exits were zero,
both stderr files were empty, and original source/compiler bytes were unchanged.

The first authorized native campaign performed one GCC build (exit 0) and one
native invocation (exit 1). Its failed image is 29,728 bytes with SHA-256
`44164ec5387369e17203a3dad31adc9afc88f3ae27c7c3dcd581d3085b627c99`.
The full report, command streams, tool-terminal receipts, source, methods,
object and failed image remain in `native-failure-01`; none is overwritten.

The reviewed pure linked-byte check confirmed that the failed image physically
contains all 8,133 original HIA text bytes and all 352 ABI metadata bytes
unchanged, including internal implementation beyond the 101-byte export wrapper.
It also checked export binding, zero object relocations and a non-executable
stack. Both command closures and the final ownership closure were complete with
empty signal/reap lists. Six host executables were fully reread unchanged.
These structural observations do not change the semantic FAIL.

## Corrected native campaign

After independent review and publication of the corrected fixture/method and
fresh preflight, the new campaign completed in terminal `479703` with exit 0.
It performed exactly one GCC build and one native invocation, each exiting 0
with empty stderr. Native stdout is the retained 566-byte PASS record. There
was no new HIA compilation and no replay or overwrite of the earlier failure.

The actual result includes 25,872 original scalar tuples, 78,128 HIA entries,
12,754 positive-bound mathematical cases, 517,173 exact candidate comparisons
and all 1,932 independently checked zero-bound cases. All original input
generation and borrowed-view/refusal coverage remain present.

The successful image is 30,072 bytes, SHA-256
`d9cccf94cf11df1d3c43d9e7b113465334f84a9c3ede99eb632d2c1a1957a9de`.
The reviewed pure data helper confirmed all 8,133 HIA text bytes and all 352 ABI
metadata bytes equal the same original object. Export binding, zero object
relocations and non-executable stack checks also passed. Original GCC/native
streams, report, exact tool-terminal result, image and post-run custody are
retained in `native-corrected-01`.

Across the component history there are two HIA compiler invocations, two GCC
builds and two native invocations: the original oracle-domain failure and the
separately corrected pass. The aggregate number of HIA entries across both
native runs is not reported because the first run terminated without counters.

This closes the finite LP64 userspace helper qualification represented here.
It does not establish exhaustive execution of all u64 tuples, a universal
best-fraction theorem, a hermetic host SDK, original two-pointer/all-architecture
C ABI equivalence, a kernel caller, guest/SMP behavior or full Linux completion.
