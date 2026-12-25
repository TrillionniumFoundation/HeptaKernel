# Bounded Linux bitmap predicates ordinary data adapter

This candidate connects the twelve fixed bitmap predicate and reduction value
profiles to a private ordinary native test runner. Its own source controls,
PREP, BUILD/HOST/SAVED stages remain unexecuted. Qualification must come from
the separately authorized actual stages and cannot be inherited from the
source-only controls or the parent bitmap-binary adapter.

## Original implementation and exact scope

The original 57 source inputs remain byte-identical, including the twelve HIA
exports, ABI, independent integer-set reference, deterministic corpus, typed
VM, original SOURCE20 controls, full parent fixtures and pinned Linux texts.
The component implements empty, full, equal, intersects, subset and weight,
each with a 32-bit and 64-bit unsigned-long value profile. This does not claim
an executed 32-bit machine ABI or completion of the bitmap subsystem.

The data adapter imports only the original corpus and independent reference.
It does not import the original author, typed interpreter, source controls,
compiler or native runner. The private runner is source data in this cohort.

The exact ABI remains result-u64, effect mask 10 (read and trap), no imports,
metadata contract 1 and 3,872 metadata bytes. Unary entries use [6,1] and three
register words. Paired entries use [6,1,1] and four register words. Both have
one readonly captured buffer and no mutable output; output_index is None.
A scalar predicate result is the raw integer word 0 or 1, never Python bool.
Weight may return any integer from 0 through normalized nbits. Invalid
captured profiles return the full unsigned -22 word 18446744073709551594.

## Captured buffers, normalization and admission

Unary capture is at most 4,096 bytes. Paired capture is at most 8,192 bytes for
two logical bitmaps, each bounded to 4,096 bytes. The left slice starts at zero.
The right byte offset keeps its full u64 value, and its logical source slice
may overlap the left slice. There is no independent output allocation.

For both profiles, raw nbits is retained as a u64 carrier and only the original
model/HIA normalizes its low 32 bits. Capture cap checks precede the zero-count
identity. A normalized zero count performs no byte access and ignores a paired
right offset, including U64_MAX. Empty/full/equal/subset return 1 there;
intersects/weight return 0. An oversized capture still refuses zero count.

For nonzero counts, the profile requires nbits at most 32,768 and the entire
rounded 4-byte or 8-byte word extent. Paired input additionally requires right
not beyond the capture and extent not beyond length-minus-right. No overflowing
right-plus-extent sum is used. Bits beyond logical nbits do not contribute to
any of these six results, although the complete final word must be resident.
Both success and refusal leave the entire captured root and its guards intact.

The original ABI output.rootspan_bytes is zero because there is no mutable
output. It is not the ordinary observer's total allocation comparison count:
the readonly input allocation and both of its guards are always compared.

## Corpus and strict observations

All 11,316 original rows, labels, fields, order and full raw words are retained.
Original arguments keep their bytearray field type in an independent copy;
native args use an immutable complete bytes value. No high-word normalization
or truncation occurs in the adapter. Six unary exports have 865 rows each;
six paired exports have 1,021 rows each.

Eight offsets 0 through 7 plan 90,528 synthetic ordinary observations. Every
observation covers the full captured allocation, prefix guard and suffix guard.
The independent static census predicts 31,872,712 bytes for one comparison of
each complete root, or 63,745,424 logical bytes across both before/after images.
It predicts 73,536 admitted and 16,992 refused rows after alignment expansion.
These are static corpus counts, not executed machine results.

The 192 original seven-field GOLDENS plan 1,536 offset observations. They
include zero identities, complete-word extent refusals, ignored tail bits,
paired aliases, raw high words and weight boundaries.

Sixteen new data-control methods cover the complete ABI, all original rows,
strict carrier and arity checks, whole-buffer observations, fixed goldens,
low32 aliases, full-width right offsets, aliasing logical slices, cap-first
zero behavior, tail masks, maximum counts, malformed oracle record refusal,
the complete flat Linux lock and all source identities.

The controls include 104 targeted synthetic-record refusals and 1,368 genuine
JSON adversarial observations of the pinned generic validator. They cover
bool-versus-int and float-versus-int aliases; exact dict/list/None shapes;
missing, extra and wrong-typed fields; raw word bounds; all complete captured
bytes; root index; synthetic address arithmetic; and prefix/payload/suffix
corruption. Both unary and paired forms are exercised at scalar words 0 and 1.

## Provenance and private integration

All 43 author pins are copied in order from the original author; 36 are
complete fixed Linux files and seven retain the profile, parent fixtures and
literal source. The lock's nine top-level fields, eight fields in each Linux
file row and nine fields in each definition are checked explicitly against
their real schema. No nested linux object is invented.

The private runner derives directly from the complete published shared27
parent 435acc7f033cf04a27fc9eb84ff0b14dd9310d4c. Four complete positioned edits
register only this component, its corpus, author data paths and eight offsets.
Only source_paths and campaign_alignments change. All 36 other functions,
GuardedRoot, the strict observer and static helper fixture remain identical.
The live shared runner, launchers, workflows and Makefile are untouched.

The adapter derives from the actual bitmap-binary adapter with seven complete
positioned edits and preserves _checked_pin. The control file has a complete
forward/reverse transform to the actual bitmap-binary controls; twelve common
top-level helpers remain byte-identical. Original full parent files accompany
the transforms. A fresh independent PREP must confirm the complete 68-input
cohort, AST imports and all sixteen method names before any source execution.

The source-only HIA instruction/block budgets remain 65,536 and 8,192. This
cohort does not rerun the original SOURCE20 or reinterpret its existing result.
Future ordinary closure, compilation, machine execution and saved replay need
their own measured manifests and original receipts.
