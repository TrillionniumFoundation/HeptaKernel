# Four-object ordinary stack alternate v2

This alternate extends v1's two numeric object substitutions with
two independent ordinary integer candidates. It reuses 88 exact
historical v15 object bytes. The historical source, v15 library and
actual v1 guard receipt are immutable; this is not a production
replacement. Every ABI signature remains identical, and the 260
typed edge roster resolves incoming callers to the actual candidate
provider identity, not its old object.

## Numeric normalization

The old normalize projection chooses w=8<<(k&3), then retains the low w
bits, sign extending only when k>=4 (except w=64 simply returns the
input). The new shift distance s=64-w is always in {0,32,48,56}.
Shifting left by s retains the same low w bits at the top of the word;
logical right shift by s restores the unsigned value, while arithmetic
right shift by s restores its sign extension. At s=0 both give back
the exact original bit pattern. No raw-kind behavior changes, even
outside the valid type codes, and no invalid shift count is introduced.
The old six remaining exports' source text is unchanged. Direct
ordinary C fixed-width cast and old native checks cover 10076 inputs
per positive profile. The previously qualified 100416-row original
mixed-closest transcript and actual semantic mutants pass unchanged.

## Triple min/max/clamp numeric proof

Each original pair flag first validates a supplied proof of nonnegativity
for either typed value. For valid kind codes, negativity is the raw
sign bit at the declared width for signed kinds 4..7; small unsigned
and bool are never negative. Per-value status is therefore computed
once: marker 8 for a contradicted proof, otherwise the original
type-class mask 1/2/3. A pair emits 8 if either marker is present,
else 2 for an empty class intersection, else zero. OR'ing all three
pairs gives exactly the original pair-flag combination including the
case that a separate pair reports incompatibility after another proof
contradiction. The original inversion proof still rejects with 4/8;
invalid mode remains 1. Any proof bit 3 implies a nonzero flag, so
the value route can refuse directly without computing its inverse
comparison. Valid common kinds are precisely u32/u64/i32/i64. The
narrow casts and signed or unsigned comparisons preserve the original
promoted comparison and result bit pattern (equal operands have equal
projected bits). The original nested min3/max3 pairing and high-first
dynamic clamp are preserved; no assumption of a globally common
comparison type is made. The ordinary bool adaptation inlines the
same width projection rather than adding a deep generic wrapper.

The exact old transcript for all 279936 flag/value projections is
unchanged, including variable old-candidate parity, original C O2
and UBSan 12288 literal/range comparisons, actual i386 original C 768,
compile controls, three semantic mutants and the scoped three missing
provider controls. All 221 external C exports are re-run with the
unchanged 291-call fixture. No change to the old semantic bounds.

## Stack evidence

The original mathematical fixed-frame analyzer gives the new flags
and values conservative native bounds of 3952 and 4016 bytes versus
v1's 5680 and 7184, respectively. The unchanged planning formula
3*(native+8)+4096 yields 15976 and 16168, both below 16384. Across the
221 math exports the number above this planning threshold falls from
60 to 58. The actual 290 cross-pack host fixture and its independent
decoder remain separate owner qualification; v1's actual success is
not automatically assigned to v2. No real kernel stack, interrupt,
production, or other target native qualification is claimed.
