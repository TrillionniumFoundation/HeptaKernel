# Timecounter v1: independent source algorithm review

Status: **source review only; native and original-C qualification remain pending**.

This review covers the generated HIA algorithm and ABI contract for
`native_linux_timecounter_init_v1`, `native_linux_timecounter_read_v1`, and
`native_linux_timecounter_cyc2time_v1`. It records no interpreter, compiler,
target-library, native target, original-C target, or guest execution.

## Source identities read

The complete original Linux header and implementation were read before the
executor reset. Their fixed upstream commit is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

| File | Bytes | SHA-256 | Git blob |
| --- | ---: | --- | --- |
| Original include/linux/timecounter.h | 5,299 | bb7a03cf311c9a6a28a75ebfe1ba7ce2d824672a6c19273facec59ab738ccfab | 7de6b350e55905095f0928ea15ff0eee9b1223c0 |
| Original kernel/time/timecounter.c | 1,591 | 4fc3980c2149db048df62e803231e421c7b55b4ebe83b65fde658a3a613d9a0a | 2e64dbb6302d71d8b092d92dda0b71c99cdc053d |
| Reviewed author revision | 16,519 | c6ae26dd0c855b69ee64f55e0f5f4f43423830c1fc968306ecfa31c8e15150bb | 68b724ba0fb2fbf331cc3ef826d728e1631b0dc6 |
| Reviewed ABI revision | 5,336 | 0435e8c884f9e1587ee4d547325045d7571588c9c23ba7a9b7ac8ff7041ea5a1 | bbf37d7c02922bb76fbb920cc096b1690ef7bb39 |

The first generated HIA body was read directly. Its read operation declared
`to_new_nsec` twice in one block. The author was corrected to generate the
result offset as `result_to_new_nsec`. The corrected author and ABI were then
read in full. The corrected ABI binds an 18,166-byte HIA body with SHA-256
`efff9add3ad615b92b21c26572c1bdba2c885876b4271451325fa8797de08e16`.
This identity is the author's recorded generated-body binding; the final frozen
source set must retain its own complete-byte check.

The reviewed ABI still names `torvalds/linux`. Upstream acquisition provenance
must be resolved against the project's `gregkh/linux` baseline before freezing
the complete source lock. The author has reported separate retrieval of the
same fifteen complete files from gregkh; those transfer receipts belong in the
source-preparation record.

## Observable boundary

The HIA input is an already acquired full-width counter sample. The HIA
function does not invoke a hardware counter reader. Original C must invoke its
real callback once for init, once for read, and zero times for cyc2time. The C
observation must retain both actual callback count and actual returned sample.
Matching arithmetic alone cannot establish callback behavior.

The 64-byte serialized HIA state contains a version, an immutable configuration
snapshot, and the four mutable timecounter values. It is a selected explicit
owner contract. It does not represent arbitrary C pointer aliases or arbitrary
mutation of a live cyclecounter configuration.

Init requires disjoint request and destination owners. Read requires disjoint
state and result owners. Cyc2time requires a stable readonly state and a
disjoint mutable result. The published contract explicitly names these pairs.
Byte stores therefore establish exclusive-owner behavior; they do not establish
atomic 64-bit publication or concurrent reader safety.

All views require their complete supplied extents to remain valid. The
minimum-length and INT64_MAX checks precede the first byte load. Invalid state
content is checked before any store. Only the designated state fields and the
first result word may change; refusal must preserve every supplied owner byte.

## Arithmetic correspondence

All multiplication, addition and subtraction below use unsigned 64-bit wrap
at the operation shown. They are not unbounded mathematical intermediate
values.

**Initialization.** The request's raw multiplier and raw shift are reduced to
their low 32 bits, matching the original u32 configuration fields. A shift
below 64 admits the original expression `(1ULL << shift) - 1`. The HIA state
then records the supplied current sample, initial timestamp, fractional mask
and zero fractional residue. Shift 64 and larger low32 values are outside the
defined original shift operation and must not reach original C.

**Read.** The original operation computes
`delta = (now - cycle_last) & cycle_mask`,
`scaled = delta * mult + frac`,
`new_frac = scaled & fractional_mask`,
`ns_offset = scaled >> shift`, and
`new_nsec = nsec + ns_offset`.
The HIA source uses the same unsigned operations and updates fraction,
cycle_last and nsec in the original field order. Its returned status is
separate from the full nanosecond word written to the result owner.

**Cyc2time.** Both implementations select the backward branch exactly when
`((stamp - cycle_last) & cycle_mask) > (cycle_mask >> 1)`.
Equality remains in the forward branch. The backward offset is
`(((cycle_last - stamp) & cycle_mask) * mult - frac) >> shift`,
with unsigned wrap before the shift, and is subtracted from nsec. The forward
branch adds
`((((stamp - cycle_last) & cycle_mask) * mult + frac) >> shift)`.
Original C modifies only a local copy of the fractional residue in its forward
branch. HIA leaves the entire readonly state unchanged.

The correspondence admits zero and noncontiguous cycle masks, multiplier zero,
unsigned product overflow, nsec wrap and every full result bit pattern. The
result channel supports values numerically equal to an encoded errno because
the API has a separate status word.

## Canonical-state restrictions

The HIA state requires version 1, a zero-extended u32 multiplier, shift below
64, the init-derived fractional mask and a residue no larger than that mask.
These are explicitly selected representation invariants. Some C structures
outside these invariants still have defined C arithmetic. Such HIA refusals
must be recorded as HIA-only cases, with no fabricated original-C return and
no claim that the entire C-defined structure domain was implemented.

The reviewed ABI explicitly states this distinction and the required owner
pairs. The qualification must enforce those declarations while preserving the
full unsigned arithmetic comparison.

## Remaining qualification requirements

The complete source lock, translation unit, independent model, finite corpus,
native build driver and observation reader still require review. The first
native campaign should include at least:

- Low32 aliases for multiplier and shift, shifts 0 and 63, zero/noncontiguous
  masks, maximum multipliers and complete-u64 outputs.
- Fractional carry across retained reads, physical retained state on each side,
  counter wrap, product wrap and timestamp wrap.
- Exact half-cycle equality and adjacent values, backward subtraction with a
  nonzero fraction, and complete readonly-state preservation on queries.
- Short and oversized views, canonical-state refusals, untouched suffixes and
  actual no-access refusals that do not invoke undefined C.
- Real original void init behavior, typed u64 read/query returns and the real
  C callback trace, independent of model expectations.
- Distinguishing incorrect compiled variants for fraction loss, missing wrap,
  half-cycle branch error, backward fraction sign and narrowed result values.

The implementation does not yet supply calibrated hardware clock acquisition,
CLOCK_MONOTONIC, vDSO or syscall integration, SMP publication, or default-kernel
adoption. Those remain separate implementation and qualification steps.

## Follow-up: complete original source binding

The final corrected HIA body was subsequently read in full: 18,166 bytes,
SHA-256 `efff9add3ad615b92b21c26572c1bdba2c885876b4271451325fa8797de08e16`.
The provenance correction changes the ABI to 5,334 bytes, SHA-256
`1b948d2a7bdfd7012dcddd98cdcb7ea87ff99fdb466d51353362020512bd2c4d`.
The C translation unit is 8,195 bytes, SHA-256
`c9a33375de40d4ec0fdebf4c87f73e5b3a72ca130a6d201840619ffe68904834`;
the source lock is 30,922 bytes, SHA-256
`ab47e26b9777b9b87080293b9bd4e0f64b9a6009f0c24020cd686dc907bf2c58`.

Independent retrieval from `gregkh/linux` verifies all fifteen complete
upstream files, totaling 38,603 bytes. A walk of fourteen Git trees binds every
path, file mode and object ID to the fixed commit and root tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`. All thirteen original regions,
totaling 2,300 bytes, match their original byte offsets, first line numbers,
region hashes and translation-unit offsets. See
[original-source-proof.json](original-source-proof.json). This resolves the
earlier provenance-label item.

The complete C bridge was also reviewed. It calls the unchanged original
functions with genuine original C structures and a noinline callback carrying
volatile observation fields. Its persistent external representation is the
serialized state owner. It reconstructs local C structures on each wrapper
call, so persistent original C structure addresses are outside this fixture's
claim. The future native driver must carry each side's actual serialized
post-state and record explicit caller edits separately.

The C build must use `-fvisibility=hidden` if it retains the lock's statement
that only the three explicitly default-visible oracle wrappers are exported.
The original init/read functions remain global definitions in the exact
retained C source. This is a build-contract requirement, not a reason to change
those original definitions.

[boundary-witnesses.json](boundary-witnesses.json) contains three independently
calculated unsigned-arithmetic expectations, including backward fractional
underflow and both sides of the half-cycle comparison. These are analytic
reference vectors. They are not native execution observations.
