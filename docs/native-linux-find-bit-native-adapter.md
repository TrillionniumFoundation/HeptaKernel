# Bounded find-bit ordinary native adapter — unexecuted draft

This independent adapter retains the published Linux find-bit source tuple at
commit `07948c50c086f3bcf8c6a3e2454039523a834809`. The original 20 source
controls passed in their own recorded source campaign. This adapter, its new
data controls and every native phase remain unexecuted.

## Contract

The four exports are next-set and next-zero searches for explicit 32-bit and
64-bit unsigned-long numeric profiles. Their machine parameter codes are
`[6,1,1,7]`: a captured read buffer, raw size, raw offset, and a mutable output
buffer. Those four source parameters occupy exactly six machine words. The
output is eight little-endian bytes at argument index 3. Four complete metadata
records occupy 1,312 bytes, with effect mask 14, result code 1, agreement 1,
no imports and no state records. Both complete buffer allocations must be
disjoint and stable during a call.

The 32-bit entries normalize both scalar values modulo 2^32 inside the existing
HIA; the 64-bit entries retain the whole u64. The adapter always preserves the
original raw words and never performs that normalization for the machine.
Python carriers must be exact integers in 0..2^64-1; booleans, floats and wider
integers are refused before constructing a case.

The existing admission sequence is retained: output length must be exactly 8;
captured length must be at most 4,096; normalized offset at or past size returns
size without any captured loads. Other cases require size at most 32,768 bits
and every intersected complete Linux word, including padding bytes of the final
partial word. A search may not return a padding-bit position beyond size.
Every failure preserves the complete output allocation and the complete input.
This is a resident captured-buffer leaf contract, without an invalid-pointer,
fault, concurrency, allocator, scheduler or complete bitmap-subsystem claim.

## Corpus and planned observations

All 12,028 original generator rows retain their three original fields
(`label`, `entry`, `arguments`), order, captured bytes, both raw words and
output poison. Each adapter row adds the generic-runner fields while owning
an independent mutable output. The two byte views are copied independently,
including when a caller supplies overlapping Python views. That clone operation
does not represent an admission of overlapping machine allocations.

Eight offsets 0..7 are planned for both independent roots: 96,224 synthetic
data observations, and the same number of future host calls if a separate
ordinary native campaign is approved. No address in a synthetic record is a
measured host address. The 128 original eight-field LITERALS are parsed as
literal data and planned at all eight offsets (1,024 observations). The original
source20 suite and its text interpreter are not imported or rerun.

The independent data suite has 16 methods. It checks all original fields,
complete roots, strict Python carriers, literal expectations, low32 aliases,
whole-word capture boundaries, 4-KiB limits, early empty results, all output
shape refusals, independent clone ownership, malformed oracle responses,
full author and Linux pins, filesystem identity refusal, and complete ancestry.
It also executes only selected original pure validation functions copied from
the private runner's AST, using synthetic JSON objects. Exact dict/list/int
contracts cover arguments, roots, indices, words, geometry and complete hex
strings, including bool/float values that compare equal under ordinary Python
equality. These checks do not load machine code.

## Source and private runner ancestry

The adapter descends from the complete published kstrtoull adapter
`260e81750ec351e195ef44fe93aa4e989681fb17` through eight fully recorded edits.
Its pin-reader function is unchanged. All 30 author data pins are copied in
original order and with bytes, SHA256, Git and mode; 24 are exactly the Linux
lock's local paths. The other six retain the toolchain profile, complete parent
sources, literal facts and full VM inverse.

The private runner descends from current published
`435acc7f033cf04a27fc9eb84ff0b14dd9310d4c` through four additions: component
registry, corpus route, author-data source discovery and the new component's
eight offsets. The other 27 components are unchanged. All 36 unaffected
top-level functions, GuardedRoot and the complete strict observer remain
byte-identical. The static admission helper remains
`8ee2dcae191015a71a8301a4559e853da09a16a6`.
The private proposal is fixture data; no shared production file, Make target,
workflow, default runtime or main branch is modified.

The draft source cohort will be measured by its own future preparation.
A source-pool size is not a measured native closure. Original source20,
future adapter16 and future BUILD/HOST/SAVED remain distinct qualifications.
The existing compiler, static linker, decoder, stack, loading, sealed objects,
guards and replay policies are not relaxed.

## Evidence status

Core source text, complete parent texts and whole inverse transformations are
reviewable Git objects. Their creation is not project execution. Native BUILD,
host calls, saved-observation replay and any default integration are pending.
Original raw evidence and any future public privacy projection must retain
separate identities; a projection never substitutes for original execution pins.
