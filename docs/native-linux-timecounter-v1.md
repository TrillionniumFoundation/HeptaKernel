# Linux timecounter state boundary v1

## Current scope

This is a source-only addition for Linux `timecounter_init`, `timecounter_read`
and `timecounter_cyc2time`. It closes the explicit state interface above an
already supplied cycle sample: configuration, last cycle, accumulated
nanoseconds and fractional remainder now have an owned, serializable boundary.
It does not read a hardware counter or integrate `clock_gettime`, timer IRQs,
the scheduler, the default kernel, or SMP. No HIA compilation, native call,
original-C call or guest boot is claimed by this source delivery.

The fixed upstream source is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Fifteen complete files (38,603 bytes)
and thirteen unchanged regions (2,300 bytes) are retained. The initial retrieval
used the same commit through `torvalds/linux`; a second actual retrieval from
`gregkh/linux` compared all fifteen complete files and Git blobs. Both facts
remain in the lock. The generated isolated C translation unit is 8,195 bytes.

## Public HIA interface

| Export | Arguments | Physical words | Result |
| --- | --- | ---: | --- |
| `native_linux_timecounter_init_v1` | readonly request, mutable state | 4 | u64 status |
| `native_linux_timecounter_read_v1` | mutable state, mutable result, raw u64 sample | 5 | u64 status |
| `native_linux_timecounter_cyc2time_v1` | readonly state, mutable result, raw u64 timestamp | 5 | u64 status |

All three use the existing disjoint-view profile. Each pair of complete owners
must be physically disjoint for the entire call. Init/read require exclusive
state ownership; query requires a stable readonly snapshot. This contract does
not acquire a lock or make the sequential stores an atomic hardware transaction.
The caller supplies a counter sample from a separately admitted machine reader.

Both captured lengths must satisfy their minimum and be at most `INT64_MAX`
before any byte load. There is no 4 KiB policy cap. Invalid shape or canonical
metadata returns the u64 bit pattern `2^64-22` and changes no owner byte.
Success returns zero. Read/query store the full 64-bit timestamp in an independent
eight-byte result view, so zero, the error-code bit pattern, `2^63`, and `UINT64_MAX`
are all valid timestamp data without colliding with status.

Init's 40-byte little-endian request contains cycle mask, raw multiplier, raw
shift, current cycle and start nanoseconds. Only multiplier and shift are reduced
to low 32 bits, matching the original C fields. The selected shift must be below
64. Its 64-byte state contains eight little-endian u64 words in this order:

| Offset | State field | Canonical constraint |
| ---: | --- | --- |
| 0 | version | 1 |
| 8 | cycle mask | any u64 for exact original arithmetic |
| 16 | multiplier | zero-extended u32 |
| 24 | shift | less than 64 |
| 32 | last cycle | full u64 |
| 40 | nanoseconds | full u64 |
| 48 | fraction mask | `(1ULL << shift)-1` |
| 56 | fraction | no greater than fraction mask |

These serialized-owner checks deliberately describe a canonical subset of
original C structure states. Some other C states have defined arithmetic but are
outside this entry. Such rows are HIA refusals and do not invent C comparisons.
Valid read updates fraction, last cycle and nanoseconds in the original order.
Query changes no state byte. Complete root prefixes, suffixes and captured tails
outside the designated writes are preserved.

## Exact arithmetic and interpretation

All original additions, multiplications and subtractions wrap at unsigned 64
bits before the shift. Read uses the masked cycle difference and the stored
fraction. Query chooses the backward path only when the masked forward delta is
strictly greater than half the cycle mask. The backward numerator subtracts the
fraction with unsigned wrap. It is not a signed or saturating calculation.

For mask 255, multiplier 1, shift 2, last cycle 127, nanoseconds 100 and fraction
3, querying cycle 126 yields `13835058055282163813`: the subtraction underflows
before the right shift. With last cycle zero, querying 127 yields 132 and querying
128 yields 69. These are independent integer boundary expectations, not native
observations. Meaningful hardware time additionally requires the implementor's
counter mask, calibration, locking and sampling cadence; repeated wraps and
ambiguous half-period timestamps are not reconstructed here.

## Original C bridge and future native comparison

The exact original `struct cyclecounter`, `struct timecounter`, type definitions,
selected `unlikely` macro and six function definitions remain unchanged. The
original C structures have their real LP64 layouts (24 and 40 bytes), enforced
by compile-time assertions in the pending fixture. The three public wrappers are:

| Wrapper | Actual C arguments | Actual return |
| --- | --- | --- |
| `oracle_timecounter_init` | const u64 request pointer, u64 state pointer, u64 trace pointer | void |
| `oracle_timecounter_read` | u64 state pointer, u64 cycle sample, u64 trace pointer | u64 |
| `oracle_timecounter_cyc2time` | const u64 state pointer, u64 cycle timestamp, u64 trace pointer | u64 |

Here u64 is the original unsigned long long type. Original callback calls enter
a real noinline function through `cyclecounter.read`. Volatile fields record
the actual callback count and the actual returned sample, then publish them to a
separate, caller-disjoint 16-byte trace owner. Init/read are expected to record
one callback; query zero. These expectations are not substituted for observations.

Each C wrapper reconstructs stack-local original structures from that side's
actual retained serialized owner. Retention refers to the byte owners and their
real allocation continuity, not to a persistent original C structure address.
For read/query C returns a scalar and leaves the separate HIA-style result owner
unused. That C owner must retain its own bytes through later calls. It must never
be overwritten by the HIA result or a model before observing C. A future runner
must start every retained step from each side's actual preceding bytes plus the
explicit caller updates.

The pending C build must use `BUILD_FLAGS` from the reference contract, including
`-fvisibility=hidden`; otherwise the unchanged global Linux init/read functions
would also become public ELF exports. Only the three `oracle_*` wrappers carry
default visibility. Two fresh compiles, exact export/import/ELF checks and a
saved file-only verification are still required. No compiler is invoked by the
source provenance checker in this delivery.

All C word views require eight-byte alignment. A future differential runner may
project a complete C owner to an aligned allocation while recording its entire
padding and guards. HIA byte offsets and readonly query state are independently
checked. The real C trace owner has its own guards and must be physically disjoint
from both data owners. Shape-valid null pointers are never fabricated as tests.

## Prepared verification and remaining qualification

The deterministic catalog covers low32 normalization, all four-bit cycle pairs,
all byte cycle values at three previous positions, wide wrap boundaries, full
timestamp carriers, malformed canonical states, short roots, long captures,
unaligned HIA offsets, exact guarded ends, and shape-only null refusals. One
twenty-step retained session includes fractional carry, past/future queries,
refusal with state preservation, explicit caller repair and reinitialization.
Fourteen safe returning wrong source variants preserve function/block reachability.

The new Python tests compare the model against independent limb arithmetic,
verify the three known boundary values, complete owner preservation, original-C
result/trace separation and the retained side histories. A static source test
checks SSA uniqueness, block argument counts, helper reachability and all mutant
control-flow graphs. It is not a compiler proof. Source-test terminal records
must state their own scope and must not be counted as HIA or C observations.

Still pending are original-tool HIA compilation, full stack proof for all exports,
the original-C two-build reference, actual native/protected calls, complete FFI
attempt/return and owner observations, returning-mutant detection, audited saved
replay, independent raw-record readback and durable evidence publication. No old
clocksource, default104 adoption, 48-boot evidence or stopped workstream is rerun.
