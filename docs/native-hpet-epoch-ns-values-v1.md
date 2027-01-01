# Fixed-epoch HPET nanosecond values v1

This ordinary-buffer component performs exact numerical conversion of supplied
cycle and femtosecond-period values. It does not read a device, establish a
clock generation, authenticate an owner or provide process CPU time.

The existing linux_clocksource_cyc2ns_v1 and linux_clocksource_elapsed_v1
helpers remain unchanged. Their released contract intentionally retains
unsigned multiply wrap, normalized low32 multiplier/shift parameters, and in
the elapsed composition masked/clamped deltas. Those semantics are different
from this component's exact fixed-epoch rational conversion with explicit
overflow refusal. The author and build reader pin all four existing source/ABI
files to prevent silently changing their contract.

## Ordinary interface

One complete disjoint-profile HIA object has one exported function and no
imports or external relocations:

    native_hpet_epoch_ns_values_v1(request:readbuf, output:mutbuf) -> u64

The request is exactly 40 bytes, and the output is exactly 32 bytes.
All fields are little-endian unsigned 64-bit words.

| Request offset | Field |
| --- | --- |
| 0 | version, exactly 1 |
| 8 | cycles |
| 16 | epoch_cycles |
| 24 | period_fs, 1 through 100000000 |
| 32 | reserved, exactly zero |

| Output offset | Field |
| --- | --- |
| 0 | now_ns |
| 8 | subnanosecond_remainder_fs |
| 16 | delta_cycles |
| 24 | period_fs |

The same complete mutable output allocation is preserved on every refusal.
The read-only request is unchanged on success and refusal. The caller supplies
valid disjoint resident memory and serializes output access. No protected
pointer, usercopy, atomic publication or memory-fault experiment is part of
this interface.

## Exact arithmetic and range

Let delta = cycles - epoch_cycles and D = 1000000 femtoseconds per nanosecond.
For every accepted request:

    delta * period_fs = now_ns * D + subnanosecond_remainder_fs
    0 <= subnanosecond_remainder_fs < D
    0 <= now_ns <= UINT64_MAX

The equality uses mathematical integers, not wrapped machine multiplication.

The HIA implementation first rejects cycles below epoch and invalid periods.
It computes delta = q*D+r, with 0 <= r < D. Before q*period it checks
q <= UINT64_MAX/period. The other product is bounded:

    r * period <= 999999 * 100000000 = 99999900000000 < 2^64

It divides that bounded product by D, adds the fractional quotient to the
guarded whole part, and rejects a wrapped final addition before any store.
The remainder of the bounded product is the exact femtosecond remainder of
the full mathematical product.

All DIV/REM operations use the existing checked unsigned HIA operations.
The native stack analysis uses the unchanged already reviewed unsigned
arithmetic analyzer and its original stack policy. It does not ignore DIV
instructions or weaken a stack rule. Possible arithmetic exception sites stay
visible in the report; no general divide-exception-freedom claim is invented.

## Fixed epoch and repeated samples

The component is stateless. A future protected clock-domain producer must bind
one epoch, one period and a stable generation across requests. A cycle value
below a previous request but still at least the supplied epoch is not rejected
by this converter; the actual hardware producer and interval owner supply
inter-sample monotonicity.

Convert each sample relative to the same epoch. Do not repeatedly add
floor(delta_since_previous_sample * period / D), which can discard fractional
nanoseconds on every small interval.

For example, with period 333333 fs and epoch zero, cycles 1, 2 and 3 have
zero whole nanoseconds, while cycles 4 has exactly 1 ns plus 333332 fs.
The returned remainder makes that behavior directly checkable.

The provisional HPET provider's output includes cycles, period_fs and
epoch_cycles, but forming this request from a real protected provider output
is a separate transport interface. Its changing sample_number is not a clock
incarnation. This converter issues no incarnation and treats no supplied
handle as authentication.

## Status and admission order

| Value | Component status |
| --- | --- |
| 0 | OK |
| 1 | BAD_SHAPE |
| 2 | BAD_REQUEST |
| 3 | BAD_PERIOD |
| 4 | CYCLES_BEFORE_EPOCH |
| 5 | NS_OVERFLOW |

Both lengths are checked before payload reads. Version/reserved checks precede
period checks, followed by cycle ordering, whole-product capacity and final
addition capacity. Every fallible decision precedes the first output write.
These statuses are not Linux syscall errno values.

## Independent native qualification

The independent Python oracle imports no author or native/build implementation.
It calculates the full mathematical product with Python integers and uses
divmod once, rather than reproducing the HIA quotient/split algorithm.

Fixtures cover full u64 cycles and epochs, high32 alias cases, invalid periods,
wrong version/reserved/shape, zero duration, subnanosecond remainders, exact
UINT64_MAX nanoseconds, both overflow guards, and fixed-seed large values.
Five histories preserve the same actual request/output allocations, including
fixed-epoch ascending samples, refused samples between valid ones and a prior
maximum output followed by an overflowing request.

The native runner saves every complete before/after envelope with 64-byte
canaries before checking the mathematical result. It compiles twice with empty
PATH, executes the locked admission gate, links the complete object, compares
the entire loaded text before/after, and measures the complete export graph.

The saved reader rechecks the frozen source closure, compiler/tool identities,
all compiled and linked artifacts, exact ABI/admission results, stack graph,
journal and every recorded byte. Its saved-mode entry disables ctypes.CDLL;
inconsistent-copy checks operate only on saved Python records.

Use fresh output directories:

    python3 -I -S -B tests/test_hpet_epoch_ns_values_v1.py --core-compiler CORE --disjoint-compiler-dir DISJOINT --output NEW_NATIVE_DIR
    python3 -I -S -B tests/test_hpet_epoch_ns_values_v1.py --verify-only NEW_NATIVE_DIR/report.json
    python3 -I -S -B tests/test_hpet_epoch_ns_values_v1.py --saved-checks NEW_NATIVE_DIR/report.json --output NEW_SAVED_DIR

Actual execution reports and original development attempts belong in a
separate validation directory. The generated ABI retains source-candidate
provenance and is not rewritten after qualification.
