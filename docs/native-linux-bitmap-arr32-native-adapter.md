# Bounded bitmap/arr32 ordinary native data adapter

## Scope and source basis

This is an unexecuted 66-file adapter qualification candidate for four Linux
bitmap/arr32 conversion exports. All 55 original source files remain byte-for-byte
unchanged, including the HIA, typed interpreter, 20 source controls, complete
Linux texts, ABI, fixed literals and source lock. Root reported the original
SOURCE20 job `1a2aaf9f048-d253-22424` passed 20 tests with 0 failures, 0 errors,
55 sources and 5 modules. Its original report SHA256 is
`7dd6353e1d933e7a1f22ab56e88dae20d29379f59ece55a5863f261dcc46891c`.
The complete collector/publication binding is pending; no commit is inferred.

The direct adapter/control parents are the complete frozen Shift63 candidate
files. Those parents' unexecuted adapter status is retained explicitly. They
provide inspectable source lineage, not inherited qualification. The private
runner has the actual shared27 source `435acc7f033cf04a27fc9eb84ff0b14dd9310d4c`
as its full-file parent. No shared production file is changed.

## ABI and bounded contract

Four exports have parameter codes `[6, 7, 1]`: one readonly captured source,
one separate mutable destination at output argument 1, and one complete raw
u64 count. They occupy five physical ABI words, return one u64 status, retain
effect mask 14 and require 1,312 metadata bytes. There are no imports.
The four names are:

- `native_linux_bitmap_from_arr32_32_v1`
- `native_linux_bitmap_to_arr32_32_v1`
- `native_linux_bitmap_from_arr32_64_v1`
- `native_linux_bitmap_to_arr32_64_v1`

The raw word is preserved in every case and observation. Only its low 32 bits
select the logical bit count. Each complete captured root is limited to 4,096
bytes. The destination and source caps precede zero count. Normalized zero
performs no data access and leaves both complete roots unchanged. A nonzero
count must be at most 32,768.

For count n and numeric unsigned-long width W, the array extent is
`ceil(n/32)*4` and the bitmap extent is `ceil(n/W)*(W/8)`.
From-array conversion requires the array source extent and bitmap destination
extent; to-array conversion requires the bitmap source extent and array
destination extent. Both full extents are checked before any output is
published. This distinguishes a 4-byte array from an 8-byte bitmap even when
only one logical bit is selected in the W=64 profile.

Successful conversion copies the logical bits and clears all remaining bits
through the complete destination extent. Every byte after that extent, the
complete readonly source, and both roots' prefix/suffix guards remain exact.
Every bounded rejection returns encoded EINVAL `18446744073709551594` and
preserves both complete roots. The adapter owns distinct copies of Python
input/output carriers even if a caller supplied aliasing memoryviews. This
does not claim an overlapping C pointer ABI. The 32/64 widths are value
profiles; no 32-bit machine ABI is asserted.

## Original cases and planned observations

All 2,784 original case records, labels, ordering, complete bytes and raw u64
carriers are retained. Each of four exports contributes 696 cases. The runner
extension selects offsets `0,1,2,3,4,5,6,7`, giving 22,272 planned calls,
5,568 per export. The independently derived finite census is 9,056 successful
and 13,216 refused observations. These are planned data counts, not machine
results. There are 44,544 complete roots and a single-state guarded-root span
of 15,928,352 bytes; before/after accounting is 31,856,704 bytes.

The sixteen source-only data controls plan 22,272 synthetic observations,
1,024 observations from all 128 original nine-field literals, 65 malformed
synthetic-record refusals and 624 current strict JSON observer refusals.
The literal dictionaries retain distinct input/output extents, including
None for both extents in all 20 original bounded refusals. Additional per-bit
checks independently reconstruct logical bits and destination padding; they
do not call the typed interpreter or compile/load any HIA.

## Exact data closure and preserved machinery

The adapter repeats all 37 author data pins with complete identities; 26 are
fixed Linux files and eleven are the original profile, full ancestors and
literal data. The actual flat Linux lock is bound as eight top-level fields,
with six fields in each file row. The original lock repository is the full
`https://github.com/gregkh/linux` string and the pinned commit is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The private runner changes only component/corpus registration, source-data
closure and the eight-offset route. Its other 36 complete functions,
`GuardedRoot`, strict observation validation and static helper fixture are
unchanged. Only six named pure runner functions and two named pure static
functions may be extracted by the data controls. Full runner, compiler,
loader, ctypes, original source controls and typed VM remain unexecuted data.

The complete adapter, controls and private runner have sequential whole-file
forward and reverse proofs. Twelve existing data-control helpers and the
adapter's complete pin reader remain unchanged. No compiler, profile,
observer, VM fuel or resource limit is enlarged. Original HIA limits remain
65,536 instructions and 8,192 blocks; its maximum block signature is seven
typed/nine physical words and all original edge arities remain within 16.

## Qualification boundary

The new adapter SOURCE16 and all BUILD/HOST/SAVED phases remain unexecuted.
No producer process, project test, VM, compiler, native load/call, guest or
default-runtime integration was run to author this candidate. A root-reviewed
future outer must bind the complete original SOURCE20 publication and stage
all 66 exact inputs before any execution. This package neither changes
existing obligations nor claims full bitmap/cpumask or Linux completion.
