# Rational zero-bound oracle correction: source only

The first native campaign remains FAIL in `../native-failure-01` (READY
`400e238301e5675718affd32115f3bdbae8c7547`, published by ROOT in
`757572a8dd20c9c864e4ff6eb78a270b264d0f79`). Native exited 1 with exactly
`rational fixture: bounded mathematical answer\n`. No tuple or final counts
were printed. The original fixture, method, object, image and all failure evidence
are preserved.

The old mathematical oracle admitted max_n=0. Fixed Linux can exceed that zero
bound. Pure source analysis predicts its first old-oracle failure at sequenced
RNG index 392, input (37148,40767,0,12), output 1/12; this is not a runtime capture.

The correction preserves all 25872 original tuples, RNG draws/masks, three
placements, Linux/HIA comparisons, short probes, HIA source, Linux reference and
actual object. The 4187-byte main generation block and 1119-byte check_case
reference/HIA/placement prefix are byte-identical. Eleven exact fixture edit
contexts have complete inverses.

An independent closed form now checks all 1932 zero-upper-bound cases, including
d=0 -> 1/0, max_d=0 with d>0 -> max_n/1, and the two-step max_n=0 behavior with
unsigned twice-bound wrap. Strict mathematical optimality is confined to positive
bounds. All 30 original zero-bound members of the mathematical cohort remain;
nine produce nonzero numerators. Oracle failures now print the tuple and answer.

Pure data review enumerates 517173 fractions for 12754 positive-bound cases.
Zero-bound counters are 1031/1002/101/1932/30/9. Planned HIA calls remain 78128,
with 77616 successes, 512 short refusals and 78000 page lengths compared.
The complete original ordinary-input byte sequence is 827904 bytes with SHA-256
`8d5f7650db0436fb127342995aa6e5b96f0dee689b866df548456158b11111ef`.

`reviewRationalFixtureData(identityData)` is a pure JavaScript data observer:
fixed input generation, wrapping source arithmetic, independent zero-bound
closed forms and exact fraction enumeration. The caller supplies the existing
pure byte-identity helper. No compiler, C/native image or guest is executed.

The native method changes only four contexts from its first version: fixture pin
and expected strict/zero-bound counters. Original process ownership, canonical
object, GCC/reference/object pins, one GCC and one native call, 60-second command
limits and 180-second alarm remain unchanged. A separately reviewed campaign
uses fresh `/tmp/heptakernel-rational-8180-03`; it does not replace or replay
the failed campaign. This source packet has zero new subject calls.
