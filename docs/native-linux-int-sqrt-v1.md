# Supplied-word Linux integer square roots

This is a source-only candidate bound to Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. No candidate source control,
compiler, decoder, admission gate, library load, native call or guest has
executed. A later actual report must identify its exact source tuple.

## Definitions and ABI

The complete [lib/math/int_sqrt.c](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/int_sqrt.c)
and [include/linux/math.h](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h)
are locked as data. int_sqrt takes and returns unsigned long. The out-of-line
int_sqrt64 exists only when BITS_PER_LONG < 64; it delegates values at most
ULONG_MAX and handles larger u64 inputs itself. With a 64-bit unsigned long,
the header instead returns the u32 cast of int_sqrt.

| Export | Numeric input | Original definition represented | Largest result |
| --- | --- | --- | ---: |
| native_linux_int_sqrt32_v1 | Raw u64 retained, low 32 bits selected once | int_sqrt with 32-bit unsigned long | 65535 |
| native_linux_int_sqrt64_v1 | All 64 bits retained | LP64 int_sqrt and both forms of int_sqrt64 | 4294967295 |

int_sqrt32 is a wrapper name, not an upstream symbol. Its numeric model does
not establish an executed 32-bit native ABI. The largest full-width result
fits u32, so the original header cast is exact.

Both exports take one u64 and return one zero-extended u64 integer result:
parameter/result code 1, one flattened word, metadata contract 1. There are
no buffers, imports, calls, relocations or retained state. Two ABI records
predict 32 + 320 * 2 = 672 metadata bytes; this is not a measured ELF result.
Checked right shifts retain trap effect mask 8. The complete HIA source is
two functions, twelve blocks and forty-four IR instructions, without blank
lines between functions.

## Recurrence and bounded interpreter

The HIA uses the original shift/subtract recurrence, beginning with the
largest power of four for the selected width. It performs exactly 16 or 32
rounds. Additional leading rounds compared with Linux's highest-set-bit
initialization leave x unchanged and y zero. Linux's early zero/one returns
are optional optimizations of the same numeric result. No highest-set-bit
function is evaluated at zero.

At a loop entry, let m = 4^k and let R contain the root bits already chosen.
For normalized input n, the invariant is x = n - R^2 and y = 2*R*2^k,
with R divisible by 2^(k+1). The trial y+m equals
(R+2^k)^2 - R^2. Thus x >= y+m exactly decides the next root bit.
After the final round, y is r with r^2 <= n < (r+1)^2.

For a w-bit profile, R+2^k is at most 2^(w/2)-1. The trial and partial-root
additions stay below 2^w, and subtraction is guarded. HIA wrap operations
therefore equal the exact integer recurrence for every canonical input.
The largest upper-square bound is 2^w and is never masked in the oracle.

For N rounds the exact instruction count is 9+11*N+2*popcount(r), at most
217 or 425. The interpreter's fixed fuel limit is 512. It records all
3*N+3 block entries, complete supplied block arguments, subtraction counts,
shift counts and final remainder. Parsing enforces the two ordered exports,
signatures, six ordered blocks per function, function-wide SSA uniqueness,
block-local types, successors, terminators, canonical constants and bounded
source size. Entry signature names are counted once through the entry block.
No call opcode is admitted.

The complete loop-capable interpreter parent is
2ad646632fb785ad0b105103596a2380d41f731d. Ten explicit whole-text edits have
complete forward and inverse records. The original author identity,
JSON serialization, pinned-file reading, render, emit and main functions
remain unchanged.

## Independent mathematics and planned controls

The reference uses binary search and unbounded integer multiplication. It
does not implement the shift/subtract recurrence or call floating-point sqrt.
The public input requires exact Python int in [0,2^64-1]; bool, float,
subclasses and out-of-range carriers are rejected.

| Corpus category | Rows per export |
| --- | ---: |
| Named literal boundaries | 48 |
| Every input 0 through 4095 | 4096 |
| Each u64 power of two and its two neighbors | 192 |
| Selected squares and valid adjacent values | 785 |
| Fixed full-u64 LCG words | 2048 |
| Four upper-word patterns for 128 low values | 512 |
| Total | 7681 |

The two-profile total is 15362 planned rows, preserving duplicates and raw
labels. A separate pinned fixture holds 96 literal expected values.
Independent BigInt square inequalities verified those literal facts during
static preparation; neither the Python oracle nor HIA was executed.

Twenty controls cover the full corpus, literal facts, recorded invariant,
square neighbors, high-word aliases, monotonicity, scaling, full result bytes,
fuel boundaries and strict carriers. They include 24 scoped numeric HIA
mutants, 38 structural parser refusals, exact pin/definition refusals, and
full interpreter/author lineage checks. Four deliberate fuel refusals and
two deliberate checked-shift refusals are admitted calls. Their actual
calls-minus-returns difference must remain six if the suite succeeds;
the counters are never forced equal.

Every admitted call retains an attempt followed by a return or exception.
Six original JSONL streams preserve corpus, goldens, properties, mutants,
parser-refusals and call-events. The final census reconciles all IDs,
raw words, instructions, blocks and checked shifts with original counters.

## Fixed source closure

The author pins 25 data files: 17 complete Linux sources, three complete
fixed compiler texts, the unchanged Disjoint profile lock, and four fixtures
(the complete interpreter parent/inverse, literals and complete author parent).
Ten Linux sources and the compiler texts reuse published hweight paths.
Seven additional Linux files use tests/linux_reference/int_sqrt_locked.

These are selected semantic dependencies, not a recursively closed Linux C
build or configured kernel. Nine new source/document files plus the 25 pins
form a planned 34-file cohort. Actual preparation must measure all paths,
bytes, modes and AST dependencies before source execution. No planned count
or fixed document is an actual qualification result.

Only bounded source interpretation, integer mathematics and ordinary
evidence-file I/O are proposed. Future native adapters, shared registration,
machine build, loader admission, host calls or saved replay require their
own exact closures and reviewed requests.
