# Atomic32 derived source-only evidence

This archive records source authoring and pure-data checks for six interfaces:
inc_return, dec_return, fetch_inc, fetch_dec, andnot, and fetch_andnot.

The five implementation inputs are published at their repository paths:
the HIA source, author, ABI, exact original-functions extraction, and finite
input plan. The source requires the independent kcas32.v1 profile. It uses six
real cmpxchg32 source sites and explicitly normalizes 32-bit arithmetic and
integer results. No compiler, provider, C oracle, native subject or guest was
executed during this source-only checkpoint.

## Actual results

- Author --check: exit 0, exact 3,182 source bytes.
- Finite plan generation: exit 0, 3,290 sequential cases and 20 planned
  concurrent phases; 12,400 planned concurrent returns per side.
- Author/plan -O and -OO: four expected early rejections.
- Original function/branch binding revision 2: PASS for twelve exact Linux
  raw_atomic functions, five required architecture macros and eleven excluded
  derived macros.
- ABI metadata revision 1: exit 1, duplicate Python dict key TypeError before
  ABI creation. The failed source and original streams are retained.

The plan sizes are generated input counts, not observed native results.
The expanded plan is 669,408 exact bytes with SHA-256
b95dc3b33c938346ec1baa2d306017828bcfefe371d6ffb3b2ae0435d2832d3f.
Wide integer mask inputs remain in the original Python-written JSON bytes.

## Complete archive

source-check-evidence.tar.xz contains 45 files, 1,113,800 uncompressed payload
bytes. Its 111,676 compressed bytes have SHA-256
c373446b4a687d3c3f0577d6e9002a13436e0ea2112af9ecf246698f2bd7cd7f
and Git blob ac0da47129377194806b4fef4d76cd855eeb34df.

archive-index.json binds every relative path, mode, byte count, SHA-256 and Git
blob identity. The archive was read back member by member and all 45 payloads
matched; the source directory was also re-read without changes. The archive
includes original upstream headers, original core/derived template inputs,
both ABI metadata-generator versions, exact command streams and exits, the
complete finite plan, and the preservation program.

The HIA parser/compiler, original-C preprocessing and native memory observations
are pending. There is no new native harness or component builder in this change,
and no default runtime or existing compiler lock was changed.
