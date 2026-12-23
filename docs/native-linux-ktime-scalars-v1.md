# Supplied-word Linux ktime construction and arithmetic

Nine HIA exports implement the selected Linux scalar definitions. The caller
supplies every input; each result is the complete original 64-bit word.

| Export suffix (prefix native_linux_, suffix _v1) | Arguments | Word result modulo 2^64 |
| --- | --- | --- |
| ktime_to_ns | value | value |
| ns_to_ktime | value | value |
| us_to_ktime | value | value * 1000 |
| ms_to_ktime | value | value * 1000000 |
| ktime_add_us | value, delta | value + delta * 1000 |
| ktime_add_ms | value, delta | value + delta * 1000000 |
| ktime_sub_us | value, delta | value - delta * 1000 |
| ktime_sub_ms | value, delta | value - delta * 1000000 |
| ktime_add_unsafe | value, delta | value + delta |

All parameters and results use HIA u64 metadata code 1. Each function has one
block, effect mask zero, no imports, and no memory access. The complete leaf
has nine functions, nine blocks and 26 instructions. The profile is the existing
hepta.hia.program.disjoint.v1 and its capacities are unchanged.

## Linux semantics and word transport

The selected Linux source is torvalds/linux at
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, with x86-64 LP64,
CONFIG_64BIT=y and BITS_PER_LONG=64. The existing nine complete semantic,
integer-type and word-size files are reused from
tests/linux_reference/ktime_units_locked. The author checks eight complete
inline function bodies and three complete macro definitions. The latter
include the two nanosecond macros used by the public add/subtract helpers.

The construction parameters and unit deltas in these definitions are u64.
Multiplying by the positive NSEC_PER_USEC or NSEC_PER_MSEC constant therefore
uses unsigned arithmetic. When that unsigned amount is added to or subtracted
from a signed ktime_t, the usual C arithmetic conversions also select unsigned
64-bit arithmetic for this target. ktime_add_unsafe explicitly casts its first
operand to u64 before addition. This establishes modulo-2^64 expressions over
the complete raw input domain without relying on signed arithmetic overflow.

Returning an unsigned result as ktime_t preserves its two's-complement word on
the selected Linux x86-64 ABI. This HIA boundary transports that full word
explicitly. A result with its high bit set is time data. It is not an errno,
a rejected input or a saturation signal. The identity ktime_to_ns preserves
the complete raw encoding of the caller's signed value.

These helpers do not claim the semantics of ktime_set, ktime_add_safe, or signed
overflowing ktime_add/sub. The fixed source lock is a selection of complete
semantic/type files, not a recursive C preprocessing or build closure.

## Arithmetic argument

Let M=2^64 and let [x] denote the remainder in [0,M). The HIA total wrapping
operations implement [x+y], [x-y] and [x*y]. The identity
[[x]*d]=[x*d] and the distributive identities
[[a]+[b*d]]=[a+b*d] and [[a]-[b*d]]=[a-b*d] show that every straight-line
instruction sequence implements its complete Linux word expression.

This argument includes values above S64_MAX, crossing zero, and both
multiplication and addition wrapping in the same call. No absolute-value,
signed-negation, division or checked arithmetic is used. Adding then subtracting
the same supplied delta restores the original word. Multiplying by 1000 twice
equals multiplying by 1000000 modulo M. Since 1000 is divisible by eight,
a microsecond delta of M/8 makes a complete number of word turns.

## Source shape and provenance

Every function owns its terminating newline. Functions are concatenated without
extra blank separator lines, matching the fixed v1 grammar. The published
jiffies HIA source supplies the no-effect scalar syntax precedent. The complete
fixed compiler .py.txt fixtures remain data; the author checks the existing
u64 code and total wrapping operations without importing or executing the
compiler source.

The independent reference uses unbounded Python arithmetic followed by a
Euclidean remainder. Its modules do not import HIA, author or interpreter code.
The separate bounded text interpreter accepts one block per function, exact
ordered exports, exact u64 parameters/results, total wrapping arithmetic and
returns. It rejects new effects, calls, unknown operands, other scalar types,
bad literals and blank separator lines.

The corpus includes every input bit, signed boundaries, unsigned multiplication
overflow thresholds and nearby words, patterned words, equal operands,
complement pairs and zero/extreme anchor pairs. Literal expected values retain
upper words, negative encodings, multiplication wrap and unsigned addition wrap.
Eight changed implementations must exhibit an independent counterexample.

The cases module already provides the shared scalar schema: id, entry, args
and output_index=None. Its expected function checks the full-word inputs and
returns an unchanged argument copy. The ABI includes linux_reference and the
Linux source lock includes local_path aliases.

## Qualification

The source author and 14 proposed semantic/binding controls are independent of
machine compilation. The audit captures exact commands, source bytes/modes,
actual reads, complete streams and raw full-word observations. Its event
barrier prevents native loading, subprocesses and network access. Any PASS in
that audit is a source/model result until separate fixed-tool compilation,
metadata/admission, linked text, all-export stack and native observation
checks complete.

This leaf does not change shared component registration, current workflows,
syscalls or clock acquisition. It reads no time source and retains no state.
