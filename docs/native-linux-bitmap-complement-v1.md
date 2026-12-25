# Bounded Linux bitmap complement, version 1

This unexecuted source candidate supplies
native_linux_bitmap_complement32_v1 and native_linux_bitmap_complement64_v1.
Existing bitmap bulk, range, binary and predicates sources remain unchanged.
It does not register or replace a shared ordinary runner.

## Fixed Linux definition

The basis is gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Complete lib/bitmap.c is
ed685127a1073b175f8a15352b59749b790dd8d4 (27989 bytes):
__bitmap_complement is at lines 74-79. Complete include/linux/bitmap.h is
7df1573a409c3c4959d119c337672965e27d5102 (31839 bytes):
the inline bitmap_complement is at lines 393-400.

The generic function sets lim = BITS_TO_LONGS(bits) and writes ~src[k]
for every complete unsigned-long word below lim. The small-constant branch
writes ~(*src). Neither definition applies a last-word mask. Every high
bit of the final complete word is inverted, including bits beyond nbits.
This is observed fixed upstream behavior, not an inference from other
bitmap operations.

The flat eight-key lock binds 23 complete Linux files and 12 exact
definition spans with starting lines and full identities. It includes
BITS_TO_LONGS, BITS_PER_TYPE, BITS_PER_BYTE, __KERNEL_DIV_ROUND_UP,
small_const_nbits, 32/64 unsigned-long selection, unsigned-int/u32 types,
and EINVAL. The complete original bulk 22-file evidence selection is
retained with lib/bitmap.c added. This documentary selection does not
establish a complete include or Kconfig closure.

Both profiles normalize the unsigned-int count to low32. Only complete
unsigned-long storage extent differs:

    ceil(low32(raw_nbits) / word_bits) * (word_bits / 8)

small_const_nbits explicitly excludes zero. Its positive branch and the
generic loop produce identical bytes throughout the admitted domain.

## Captured-byte contract

Each export has [6,7,1]: readonly source, independent mutable destination,
raw-u64 count. These flatten to five words and return u64. The Disjoint
profile is unchanged; read/write/trap effects give mask 14. There are no
calls or imports. Two records require 32 + 320*2 = 672 metadata bytes.

Both resident contiguous views are limited to 4096 bytes. Admission order
is explicit:

1. Check destination capture length <=4096.
2. Check source capture length <=4096.
3. Normalize count to unsigned-int low32.
4. Zero succeeds without a byte load or store after both caps.
5. Nonzero count must be <=32768 before any rounding.
6. Check the complete rounded destination extent.
7. Check the same complete source extent before any load or store.

Failure returns 18446744073709551594, the u64 carrier of -EINVAL.
The entire destination, source and both roots' external guards remain
unchanged. Success returns zero, inverts every byte of the complete source
extent into the destination, and preserves every destination byte beyond
that extent and both guards. Linux returns void; statuses are wrapper
behavior. Out-of-bound counts are rejected before arithmetic rather than
used to infer arbitrary C overflow or pointer behavior.

Source and destination must have disjoint ownership roots, even for zero.
This captured interface excludes overlapping roots, concurrent mutation,
device memory, faults, allocation and synchronization. It is not the Linux
arbitrary-pointer ABI. Numeric 32/64 profiles are not evidence of an
executed 32-bit native ABI.

## HIA and interpreter limits

The source has 2 functions, 20 blocks and 96 IR instructions, derived from
the two actual bulk-copy functions. The byte loop uses existing u64
subtraction and casts to compute 255 minus each u8. No opcode, compiler
capability or runtime profile is added.

For admitted positive byte extent N, exact costs are 37+9*N instructions,
N+8 blocks, N loads and N stores. At N=4096 these are 36901 instructions
and 4104 blocks. Zero takes 15 instructions and 4 blocks, without memory
events. Ordinary shift constants are 2, 3, 5 and 6.

Original limits remain 65536 instructions, 8192 blocks, one active frame,
32 blocks per function, 16 IR instructions per block, 65536 source bytes
and 1024 lines. All candidate construction and review is static; no
interpreter campaign, compiler, gate, loader or guest has run.

## Independent evidence plan

The oracle uses mathematical division and one arbitrary-width integer
XOR over the complete extent, independently of the HIA subtraction loop.
It imports neither the HIA parser nor interpreter.

There are 1174 finite cases, 587 per export: zero, full raw high32 aliases,
exact and short extents, 4095/4096/4097-byte captures, counts above 32768
and near the u32 maximum, and full tail patterns. Case labels and raw
carriers are retained, with a fresh mutable destination for every case.

The 96 fixed eight-field literal vectors are planned at offsets 0..7,
giving 768 observations. Forty rows directly cover 1, 31, 33, 63 and 65 bits with
source bytes 00, ff, 80 and 7f; high tail bits must invert in both directions.
Other literals cover full capacity, low32 aliases and refusal boundaries.

Twenty new controls cover all 256 first-byte values at eight offsets,
whole allocations and guards, double-complement involution, byte sums
and disjointness, cap/preflight refusal order, Python scalar/view/ownership
types, exact JSON numeric/list types, source pin drift, 48 scoped numeric
mutants, 32 parser refusals and exact budgets. Each numeric mutant must
return normally and differ in the full return/output tuple; an unrelated
exception cannot count as a numeric witness.

Planned six-stream row counts are 1174 corpus, 768 goldens, 4264 properties,
48 mutants, 32 parser refusals and98 Python/observer/pin/fuel refusals.
Planned interpreter counts are 83 parses, 6266 calls and 6260 returns.
The difference six is two instruction-fuel, two block-fuel and two
checked-shift refusals. All these are static counts, not actual results.

The full source observer keeps its parent's strict root/guard/event/type
checks; only the component route changes from a copy-name test to the
two declared exports. The full recorder has that same single route change.
No existing shared or private ordinary-native observer is modified.

## Complete lineage and source scope

The bundle contains 52 complete files: 9 live files, 23 Linux files, the
unchanged compiler/profile lock, 9 full parent fixtures, 9 whole positioned
inverse records and the literal fixture. The author binds 34 data pins
plus 18 current/core paths.

Whole-file transform counts are HIA 7, reference 3, cases 3, interpreter 5,
author 2, controls 8, ABI 1, Linux lock 1 and documentation 1. Every full result
reconstructs its parent in reverse. Eight author bodies, five interpreter
helpers, six controls helpers, two reference helpers and the corpus
pattern generator are unchanged: 22 whole helper/function bodies.
Qualification of the parent is not transferred to these 20 new controls.

After separately reviewed pure preparation installs and verifies every
file, the explanatory source-only CLI is:

    python3 -I -S -B tests/test_linux_bitmap_complement_v1.py --output ABSOLUTE_FRESH_OUTPUT

This is not an issued request. Root review, exact PREP/SOURCE envelopes and
actual results remain required. Native adaptation, build, host execution,
replay and complete raw archival are separate future qualifications.
The Linux bitmap/cpumask subsystems remain incomplete; this leaf does not
close source-family obligations or claim full Linux/rewrite completion.
