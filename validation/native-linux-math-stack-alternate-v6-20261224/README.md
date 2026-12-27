# Sixteen-object ordinary math stack alternate v6

This separate alternate retains 76 exact original v15 objects and
all previous 12 candidate semantics, adding four numerical object
alternatives only. Every external signature remains identical:
221 exports, 248 resolved typed edges and 546 actual PLT32 sites.
The unchanged original full external C fixture calls every symbol.

* The 32-bit original round-up power-of-two candidate retains its
  zero/out-of-range guard and the n=1 result exactly. For valid n>=2,
  the exact nonzero FLS of n-1 gives the zero-based highest-bit
  index, plus one gives ceil(log2(n)), and the shift count is <=31.
  The previously qualified canonical FLS provider is called directly.
  All original 12315-row actual i386 C/HIA numeric vectors and
  the original boundary guard mutant stay identical.
* Pair proof flags: for valid declared kinds 4..7, the low-width
  raw sign bit is exactly the sign of the normalized value. Other
  declared types are nonnegative. Therefore contradiction checks
  need not normalize every operand before the original kind-class
  gate. The value route already has both operands projected to the
  original common type, and direct signed or unsigned comparison
  selects the same bits without a second normalization and min/max
  wrapper. The original 75168-row proof transcript, actual original
  C literal/range and i386 profiles, all original proof rejection
  precedence and three compiled mutants remain identical.
* Proven min_not_zero: each operand's known-zero and nonnegative
  assertions are validated on its low-width projection (bool uses
  the original nonzero conversion). Any contradiction returns 8;
  otherwise the same per-type class masks intersect as before.
  A valid supplied known-zero fact can bypass class incompatibility,
  but a runtime zero alone cannot. The value route retains both
  original zero-result branches, final common-kind conversion and
  minimum selection for nonzero values. In particular, proof
  contradictions remain higher priority than incompatible masks.
  All original 150336 proof rows and compile gates, actual C and
  true i386, and three executable wrong-proof/value mutants match.
* CORDIC fixed integer coordinate: the already-locked 18 table
  entries each fit 22 bits. The new table packs two adjacent
  constants per u64, selecting the original pair by the same
  integer iteration and the entry within it by a 0/22-bit shift.
  Iteration is always 0..17, so every exact original lookup is
  recovered; the numerical recurrence, gain, branch, coordinates,
  and guards are untouched. The original 115546 wrap-profile
  values, strict defined subset, C profiles, cold HIA, four
  executable mutants and 207 no-write controls pass with the
  same numerical transcript. The separate rational coordinate
  error bound stays applicable. This is finite coordinate arithmetic,
  not any signal generation, hardware, or device activity.

The unchanged planning threshold 3*(native+8)+4096 now qualifies
five additional scalar exports: roundup_pow2_32 native2224
(10792 planned), minmax pair value3760 (15400), min_not_zero
flags2864 (12712), value3968 (16024), and fixed-coordinate
packed4000 (16120). The full math planning HOLD count becomes
41 of 221. The cross-pack owner's unchanged original 290-entry
guarded host and conservative decoder still independently qualify
the exact v6 identity. No actual kernel stack or production claim.
