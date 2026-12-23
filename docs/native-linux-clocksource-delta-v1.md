# Native Linux clocksource delta

This component implements the complete supplied-value `clocksource_delta`
function from the fixed Linux baseline
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`kernel/time/timekeeping_internal.h`.

For every four raw unsigned 64-bit words, it first subtracts the previous
counter modulo 2^64, applies the supplied counter mask, and compares that
masked difference with the supplied maximum. A difference equal to the maximum
is retained. Only a strictly greater value returns zero. Arbitrary masks,
including zero and non-contiguous masks, are accepted exactly as in the source.

## HIA contract

The closed Disjoint-profile object exports
`native_linux_clocksource_delta_v1(now,last,mask,max_delta)`.
Its four parameters and return are complete u64 words. It has one function,
three blocks, seven IR instructions, no imports, no buffers, no mutable state,
and no effects. The existing profile and all compiler locks are retained.

The deterministic author binds twelve complete source-data files, including
the complete Linux function header, unsigned-type and word-size definitions,
the existing compiler source fixtures, the existing profile lock, and the
published no-effect scalar syntax precedent. It emits the HIA source, complete
ABI and Linux source lock reproducibly; all twenty-one input files are
identified by bytes, SHA256, Git identity and mode.

## Verification

The independent Python model uses arbitrary-width arithmetic to establish the
unsigned difference before applying the mask and threshold. A bounded text
interpreter executes the actual HIA control-flow and scalar operations. Its
seven exact edits have a whole-file inverse to the published ktime_set text
interpreter `2a907e45adbe54dc8f18d6edd48cb3c3694c739c`.

The nine source controls cover complete author/source binding, exact upstream
definition and type refusals, independent-model imports, fourteen literal
full-word cases, every generated full-word vector, all 65,536 four-bit tuples
embedded in the 64-bit source, malformed IR, exact input types and argument
order, and nine semantic mutants with concrete counterexamples. Original
vectors, branch traces, refusals, mutated-source identities and counts are
written by the isolated source-audit driver.

Clock-source acquisition, timekeeper state ownership, hardware serialization,
and live clock syscall integration remain separate kernel obligations.
This leaf provides the exact unsigned delta calculation needed by those paths.
Native build and native calls require their own frozen object and saved-result
evidence; source interpreter results are identified separately.
