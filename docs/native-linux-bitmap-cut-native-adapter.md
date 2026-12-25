# Bounded Linux bitmap-cut ordinary-native data adapter

## Status and immutable source qualification

The original 47-file SOURCE20 component is published at checkpoint 203,
commit `26e0f960be34571c513b5a7ff60deaa295ddf4e3`, tree
`65d34cf1cabe0a1b4691c3fea44eb6e2d531dc65`. Its 20 tests passed with no
failures or errors. Root result `36f8894a702f8deb25a75a974331f2470ef5a89d`,
root final `7de9514c2a5d6f3c641f5a2b4a6904761a3ecdc4`, and row map
`37a17abed027b21c2c3edb26b8b397755c524747` bind those actual source results.
The complete original source bundle is
`77e5711f0b6ccdccde668fef710ef5ee64e465a6`; all 47 original file bytes and
modes remain unchanged in this adapter's 58-file input tuple.

This new adapter, its 16 data controls, private registration fixture and
BUILD/HOST/SAVED stages remain unexecuted. Existing SOURCE20 results are
source qualification only. No compiler invocation, ordinary machine call,
shared-runner update, default runtime adoption or guest execution is claimed.
The original six SOURCE20 raw streams still have metadata-only collection;
this candidate does not change that archival status.

## One allocation and the exact ABI

The two exports are `native_linux_bitmap_cut32_v1` and
`native_linux_bitmap_cut64_v1`. Both retain parameter codes
`[7,1,1,1,1]`, result code 1, effect mask 14, six physical words and dynamic
output argument 0. There is one mutable arena root; the metadata size is 672
bytes. Both numeric word-width profiles use the existing ordinary 64-bit ABI.

The complete mutable arena is copied once by the data adapter for ownership.
Its source and destination regions remain in the same allocation, preserving
exact and partial overlap. The packed raw word is
`source_byte_offset | (destination_byte_offset << 32)`; its high half is a
real destination offset, not a discarded scalar alias. The other three
complete raw-u64 carriers hold first, cut and nbits. Their low32 values govern
the operation; the complete original raw words remain in every observation.

The original admission order is retained: arena cap 8,192 bytes, normalized
nbits cap 32,768, source and destination offset admission, complete rounded
source and destination prefixes, unconditional destination first-word extent,
then conditional source keep-word extent. Each bitmap prefix is at most
4,096 bytes. All checks precede every candidate load or store. Refusals return
encoded EINVAL and preserve the complete arena.

Successful behavior keeps low first-word bits from the original source,
performs overlap-safe prefix copying, shifts the whole padded destination
suffix, and finally merges the saved low bits. The dirty tail beyond logical
nbits participates; it is not masked away. Zero nbits does not mean no access:
the conditional source keep and unconditional destination first-word merge
still apply. First beyond nbits is permitted when its actual full-word
accesses fit. The original maximum paths and compiler/interpreter limits are
unchanged: 65,536 instructions, 8,192 blocks, compiler typed/physical limit16,
component parser cap40 for actual37 blocks per function, max11 typed and12
physical internal parameters, and exact worst path64,503 instructions/5,509
blocks. The component-specific parser cap is not a compiler-limit change.

## Corpus mapping and independent controls

All 4,544 original corpus rows are preserved in original order. Every row
retains its original label, entry, arena and four scalar words, including
identical duplicates. There are 4,534 unique original labels: two generated
boundary labels occur three times and two explicit duplicate labels occur
four times. Native IDs prepend the six-digit source ordinal to the complete
original label. This reversible mapping satisfies the unchanged runner's
unique-ID rule without dropping a row or changing an original field.

There are 2,272 cases per export. Eight allocation alignment offsets,
0 through7, give a static plan of 36,352 calls and 36,352 guarded roots,
18,176 calls per export. The corpus contains276,928 payload bytes for one
alignment. Including every prefix and suffix, the planned captured root
span is4,669,184 bytes per state and9,338,368 bytes for before plus after.
These are census calculations, not machine measurements.

The original whole-integer oracle is the adapter's sole result model. The
new controls independently calculate complete results with a bit-addressed
model, including keep-before-copy and partial overlap, then compare all
4,544 rows. All128 original eight-field complete-arena literals are retained
byte for byte and checked at all8 offsets:114 successful facts and14 refusal
facts, yielding1,024 planned golden observations. No wide numeric literal is
parsed through a floating-point interchange representation.

The16 controls cover ABI/shape caps; original corpus order and duplicate
preservation; independent full-arena results and ownership; all8 guarded
alignments; all128 literals; raw low32 aliases versus real packed offsets;
overlap/dirty-tail/zero/extra-word behavior; complete refusal preservation;
strict cloning and malformed carriers; malformed oracle tuples; actual
flat Linux-lock and author literals; all source pins/definitions; path and
mode refusal; whole private ancestry; strict observation refusals; and
complete parent reversals/import boundaries.

Planned four data streams contain36,352 synthetic observations,1,024 golden
observations,80 synthetic-record refusals and336 strict native-observer
JSON refusals. The latter use84 JSON changes in four independent valid
baselines, checking real bool/float/container/word/root/address/byte
rejections by the original validator. Each refusal mutation must differ
from its baseline before rejection is tested. These controls never import
the source VM, author or whole native runner.

## Data closure and exact parent preservation

All36 author data pins are retained;23 are original fixed Linux files.
The remaining13 preserve the shared profile, complete parents, literal
facts, builder and full inverse/resource proofs. The Linux source lock is
the original flat eight-key object: repository/commit belong to the lock,
each file row has six fields, and each definition has seven fields.
The36 complete pin checks are performed even where discovery paths overlap.

The actual single-mutable-root Range adapter
`6e924a6944df366d544104fff91412afb042f5da` and its data controls
`e67bcdb482d81a7585415f9d19a75061668c46ec` are preserved as complete
parent fixtures. Adapter changes have8 explicit positional edits with
exact count1; controls use3 complete nonempty positional edits while
preserving all12 original helpers. Their proofs include whole forward
and reverse equality. Range's historical SOURCE16 start-response reset
gap remains recorded; it is not repaired by this new candidate.

The private runner derives directly from complete shared27 parent
`435acc7f033cf04a27fc9eb84ff0b14dd9310d4c` with4 positional edits:
one registration, one corpus route, one author-data discovery route, and
one eight-offset selection. All36 other native functions, the complete
GuardedRoot class and strict observation function remain byte for byte
unchanged. Static admission source
`8ee2dcae191015a71a8301a4559e853da09a16a6` is also unchanged.
The ordinary compiler and all current production sources are untouched.

## Separately released source stages

The planned adapter qualification uses the same resource boundary as the
qualified Range/Binary adapter source16 parent
`0f53450b02aa5615c2e81ac23c88b2acb7712afd`:

| Stage | Allowed work | Memory | Timeout | nice |
| --- | --- | ---: | ---: | ---: |
| PREP | Pure I/O/AST, full58 identities, original47 qualification, whole inverses and future request |1,073,741,824 bytes|300 seconds|10|
| SOURCE16 | Only the new16 data controls under the retained source-only auditor |1,073,741,824 bytes|1,200 seconds|10|

SOURCE16 retains explicit empty stdin and the parent's omitted CPU quota.
The original20 source tests are not rerun. The58-file source tuple will use
unmodified external byte slices when its bundle exceeds the1MiB stdin
limit; no JSON source or wide integer is reserialized inside a slice.
Preparation must accept the actual proof schemas: adapter five fields
including exact-int count1; controls/private four fields. The precise
outer programs, byte slices, pure assembler and two computed requests are
a subsequent independently reviewed freeze; this core package is not a
dispatchable request and grants no execution permission. Root alone may
release either source stage and any later ordinary-native stage.
