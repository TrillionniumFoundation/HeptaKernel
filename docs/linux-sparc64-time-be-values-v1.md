# SPARC64 BE direct copied time wire layouts

Six distinct raw big-endian value APIs: modern compat64 upper padding clear,
old32->LP64 signed widening and LP64->old32 truncation, for single and pair
records. Exact prior copied-time profile roster is specialized into byte
offsets by the author; no separate arithmetic model or runtime host
normalization in the new native HIA object. Equal-width native raw copy
already covered by old contracts and is not counted here. No x32-specific
BE ABI is asserted. Exact input and output lengths are tested before writes.

Original Linux source and actual SPARC compat header (no x32 override)
are pinned. Real SPARC64 BE ELF64 C uses only supplied value buffers, with
local copies replacing external copies in original helper bodies. The
six selected LP64 original helper profiles run with explicit supplied
compat mode and old64 false; no actual clock or timer exists here.
Actual original C O0/O2 matches the 948 records per provider and negative
returns 2. Two cold native x86-64 HIA providers and exact old LE reference
providers match every result, including both records and signed bit
boundaries. Old LE oracle uses explicit host byte reversal only for
comparison; new direct HIA functions do not. Three real compiled mutants
(wrong zero mask, sign extension and narrow half) differ, 72 actual
invalid-size canary guards. Repeated complete receipts identical; final
replay additionally checks exact six-symbol roster.

129 independently qualified, 122 jointly linked (historical full79).
These six new exports have not yet joined v18. No actual API syscall,
clock observation/adjustment, timer or user-pointer operation.
Physical SPARC64 HIA remains HOLD.
