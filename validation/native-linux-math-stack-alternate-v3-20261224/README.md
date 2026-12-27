# Five-object ordinary stack alternate v3

The prior qualified ordinary alternatives and original v15 graph remain
untouched. v3 reuses 87 exact v15 objects, carries forward the other
four-object variant changes, improves its integer logarithm object,
and adds one independent typed ilog2 candidate. Every external
symbol and signature remains fixed; 258 typed edges and 553 real
PLT32 reference sites resolve to the actual provider identities.

## Numeric equivalence

The intlog object retains the identical original packed table and
all fixed integer operations. The two source exports are mechanically
generated from one identical normalization and lookup template. Their
only difference is the constant result-mode flag. Table selection
and interpolation happen in order: two locked table lookups finish
before a separate helper computes the same Q24 interpolation,
including the modular u16 delta and final u32 projection. The log10
mode then performs the identical multiplier and shift on that
projected u32 value. No frame holding interpolation locals is needed
during the lookup, and no log10 wrapper needs the full other export's
frame. Both original zero results, copied buffer warning/status and
the existing table values are preserved. The original 130199-row
transcript, original C three profiles, cold objects, 134 refusals
and four compiled mutants all pass unchanged.

The typed ilog2 candidate retains the original width normalization,
signed-negative literal guard and explicit literal/dynamic selector.
A literal below two returns zero; for a nonnegative larger value the
exact zero-based FLS already gives floor(log2(value)). A runtime
narrow value is first masked to its original unsigned 32-bit
projection, while kinds 3 and 7 retain the 64-bit projection. Zero
returns -1 without calling FLS; every other actual runtime value
uses the same zero-based exact provider. Explicit const-dynamic
mode still returns -1, and invalid shape returns -2 before routing.
This removes only the redundant fallback call layers. The complete
original 11484-row transcript/5742 dynamic rows per C profile,
3438 literal HIA rows, both signed/unsigned plain-char profiles,
actual i386 original C and three semantic mutants all pass unchanged.

## Planning bounds

The unchanged conservative formula 3*(native+8)+4096 now gives
16216 bytes for each intlog2/intlog10 scalar (native bound 4032),
and 12808 bytes for typed ilog2 (native bound 2896). Thus these
three original 16KiB planning checks close without changing the
threshold. The 221-export entire math planning HOLD count becomes
55 from 58 in v2; the 290 combined result requires the independent
owner's decoder and actual unchanged guarded C fixture. The
original all-export value/short-buffer fixture runs unchanged here.
No kernel stack, interrupt, other native target or actual production
acceptance is claimed.
