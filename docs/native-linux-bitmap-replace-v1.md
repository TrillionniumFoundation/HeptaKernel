# Bounded Linux bitmap replacement

This component provides two HIA exports implementing the fixed Linux
bitmap_replace and __bitmap_replace word equation:

    dst[k] = (old[k] & ~mask[k]) | (new[k] & mask[k])

The implementation is a bounded leaf for captured bytes. It is an unexecuted
source candidate. No source suite, compiler, native loader, guest, kernel state,
allocation path, or default runtime has been run or integrated for this tuple.

## Exact source and value profiles

The complete upstream files and twelve selected definitions are locked to
gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The generic loop is
lib/bitmap.c lines 284-294; its declaration is include/linux/bitmap.h lines
179-181 and the inline wrapper is lines 585-596. The complete width, rounding,
unsigned-int and errno definitions are also retained. No protected or missing
upstream portion is reconstructed.

The exports are:

| Export | unsigned long value width | Count normalization |
| --- | ---: | --- |
| native_linux_bitmap_replace32_v1 | 32 bits | unsigned int: low 32 bits |
| native_linux_bitmap_replace64_v1 | 64 bits | unsigned int: low 32 bits |

These are explicit little-endian numerical word profiles. They do not claim a
32-bit machine ABI or arbitrary C-pointer portability. Byte offsets may be
unaligned in this captured-byte interface; bytewise access gives that extension a
defined little-endian meaning. The original C unsigned-long pointer signature
does not itself promise portable misaligned access.

Both Linux paths process complete words. Neither applies
BITMAP_LAST_WORD_MASK. A nonzero logical count of one still replaces every bit
of its first complete 32-bit or 64-bit word. small_const_nbits requires a
positive count; zero follows the generic zero-iteration behavior.

## One arena, four independently checked prefixes

Each export accepts:

    (arena:mutbuf, packed_dst_old:u64, packed_new_mask:u64, raw_nbits:u64) -> u64

The ABI parameter codes are [7,1,1,1], five physical words including the
mutable-view pointer/length pair. The status is u64, effect mask is 14
(read/write/trap), output argument is 0, and the two-export metadata plan is
672 bytes. There are no imports. Both packed words remain complete raw-u64
values in every case and observation:

    packed_dst_old = destination_byte_offset | (old_byte_offset << 32)
    packed_new_mask = new_byte_offset | (mask_byte_offset << 32)

Each half is a distinct unsigned 32-bit byte offset. No high offset half is
treated as an alias or discarded. Packing keeps all four independently variable
offsets and the count inside the existing six-word function ABI ceiling.

The complete arena is at most 16,384 bytes. Each of the four logical prefixes
is at most 4,096 bytes, and the count is at most 32,768 bits after low32
normalization. The larger arena admits four disjoint maximal prefixes as well
as every partial or exact overlap of those prefixes that fits the arena. It
does not change another component's limits.

For width W and nonzero normalized nbits, the required prefix size is

    N = ceil(nbits / W) * (W / 8).

Admission proceeds in this order:

1. Require exact original raw-u64 carriers and a contiguous mutable byte view.
2. Reject an arena longer than 16,384 bytes, including for a zero count.
3. Normalize raw_nbits to low32. Zero returns success without any byte access
   or offset-range check.
4. Reject a nonzero normalized count above 32,768.
5. Decode all four offsets and calculate N in u64.
6. For destination, old, new and mask in that order, require offset <= length,
   then N <= length - offset. All four complete prefixes pass before any load
   or store occurs.

The subtraction is reached only after its offset comparison. Within the
admitted domain every offset, extent and sum is bounded by the captured arena;
the Linux rounding expression can therefore be simplified without overflow.
This is not a claim about the macro on unrestricted unsigned-int inputs.

Success returns 0. A bounded-domain refusal returns unsigned encoded -22,
18446744073709551594, before all loads and stores. All captured bytes and both
external guard regions remain unchanged on refusal. Invalid Python/interface
types are rejected as input errors before an interpreter call begins.

## Aliases and the complete-word read barrier

The source regions and destination are slices of the same mutable arena.
At each ascending word:

1. Read the current old, new and mask bytes for every lane of that word.
2. Compute every output byte while preserving the complete word's input state.
3. Store the complete destination word.
4. Begin the next word using the resulting arena.

This matches the C assignment's complete RHS-before-store semantics. A byte
loop that immediately stores each output byte can alter a later source byte
within the same word when slices partially overlap. A whole-call snapshot also
changes behavior when a completed destination word overlaps a later source
word. Both incorrect alternatives have separate data witnesses and source
controls.

The fixed HIA unrolls four or eight byte lanes. All read blocks precede the
first write block. For the 64-bit profile, two write blocks retain the computed
eight output bytes; no next-word read occurs between those stores. Every byte
outside the complete destination prefix remains unchanged. No logical tail
mask is introduced.

The wrapper assumes one exclusively borrowed resident arena for a synchronous
call. Concurrent mutation, volatile or device memory, faults and external live
views are outside this source leaf. No locking, ownership adoption, allocator,
openat, guest or privileged action is added.

## Bounded source and existing operators

The HIA has two functions, 47 blocks and 279 instructions:

| Profile | Blocks | IR instructions | Maximum typed block parameters | Maximum physical block parameters |
| --- | ---: | ---: | ---: | ---: |
| 32 | 21 | 113 | 11 | 12 |
| 64 | 26 | 166 | 15 | 16 |

The compiler ceiling remains 16 typed and physical block parameters. No block
has more than 11 instructions and no function has more than 26 blocks.

Byte-local bit.not, bit.and and bit.or use the existing same-width integer
opcode contract, including u8. The complete pinned hepta/hia_opcodes.py is
retained from Hepta commit f33d8da316de8fdf27b504371f1a5310997ff548. Its width
set explicitly includes unsigned eight-bit integers and its bit operators
preserve operand width. The complete locked selfhost.hepta is retained and its
SHA256 is checked against the existing compiler lock. These are source
contract checks; no compiler execution is inferred from them.

The local typed interpreter explicitly admits this subset. It retains the
original checked shifts, exact carriers, function-wide SSA checks, typed edge
checks, instruction fuel and block fuel. The only observation extension is a
complete chronological memory-events list in addition to the original separate
load/store lists. The complement operator is masked to its declared result
width.

For admitted nonzero input with q complete words:

| Profile | Exact instructions | Exact entered blocks |
| --- | --- | --- |
| 32 | 57 + 54q | 15 + 5q |
| 64 | 57 + 107q | 15 + 10q |

The maxima are 55,353 instructions for width32 and 54,841 for width64. Both
visit at most 5,135 blocks, load 12,288 bytes and store 4,096 bytes. The original
65,536-instruction and 8,192-block budgets remain.

Zero uses 11 instructions and three blocks with no memory events. Refusal
costs are exact: arena cap 6/2, count cap 14/4; for region j=0..3, offset failure
31+5j instructions and 7+2j blocks, prefix failure 34+5j and 8+2j. The source
controls check these costs against actual future interpreter counters rather
than modifying the counters.

## Independent reference and meaningful source controls

The Python reference uses arbitrary-precision whole-word integers and the
equivalent equation old XOR ((old XOR new) AND mask). It snapshots only the
three current words and stores the current result before reading the next
word. The source controls use a separate per-bit selection equation and a
complete expected memory-event sequence. Neither imports a native runner.

The frozen finite corpus contains 3,328 original cases, 1,664 per profile:
length/count grids, 1,029 offset-overlap cases per profile, all 256 byte masks,
raw high-half count aliases, every prefix and offset refusal, maximum disjoint
and overlapping arenas, exact source aliases, and word-feedback cases. Cases
return independent bytearrays; labels, order, raw words and every complete arena
are retained. The corpus is finite, not an exhaustive claim over all arenas.

The 128 literal vectors have nine fields: entry, label, complete before hex,
both raw packed words, raw count, status, optional admitted extent, complete
after hex. Independent JavaScript whole-word and per-bit arithmetic agrees on
all 128 vectors. The planned source suite applies each literal at all eight
guard offsets, retaining 1,024 full-root observations. There are 108 success and
20 refusal literals, including dirty tails, large captures and partial aliases.

Twenty controls cover full sources and ABI, complete lineage inverses, all
corpus and literal values, intra-word and cross-word overlap distinctions,
zero/admission order, four-region preflight, both packed halves, exact block
traces, maxima, all eight bit-selection truth cases, strict input types,
controlled fuel failures, 48 successful-return semantic mutants, two checked
shift mutants, 32 malformed-source parser cases, all byte masks, strict
observation schemas, pin corruption and original counter closure.

The planned original streams contain 3,328 corpus, 1,024 golden, 1,698 property,
50 mutant and 32 parser-refusal records. Other refusals are 144 plus four for
each of the 42 pinned data files, hence 312. Planned interpreter counters are
83 parses, 6,104 calls and 6,098 returns. The difference of six is retained as
four controlled fuel failures plus two checked-shift failures. Instruction and
block counters include the rejected step/block and are compared with all
returned observations plus those exact nonreturn contributions.

These counts are derived from the frozen source and are still a plan. The
candidate has not run. Source controls write each retained JSONL row once and
hash the complete resulting files in bounded chunks. Raw wide integers and
whole roots are retained; observation or producer results are not synthesized
from static calculations.

## Source closure and lineage

The complete candidate declares 53 paths: eleven core paths and 42 pinned data
paths. The pins include 23 complete Linux files, the unchanged compiler lock,
complete textual parents, full inverses, literals, mutation/parser plans,
independent mathematical construction sources, shape/cost facts, and the
pinned compiler contract sources. Parent Cut material is a textual lineage
only, not inherited execution credit.

Full forward and reverse transformations retain the exact HIA, typed
interpreter, author and controls parents. Eleven author helpers, five typed
interpreter helpers and seven I/O/text controls helpers remain complete and
unchanged. The author checks the complete source, ABI, Linux definitions and
data identities. It can reconstruct the fixed HIA/ABI, but a later reviewed
PREP and SOURCE request is still required to measure the exact tuple.

No SOURCE, BUILD, HOST, SAVED, default-runtime or whole-kernel qualification is
claimed here. The intended kernel bitmap goal remains broader than this
bounded captured-buffer leaf.
