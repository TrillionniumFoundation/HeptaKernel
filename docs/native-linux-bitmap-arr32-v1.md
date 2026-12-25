# Bounded Linux bitmap / arr32 conversion, version 1

This is an unexecuted source candidate for four explicit numeric value profiles.
It implements the fixed Linux bitmap_from_arr32 and bitmap_to_arr32 definitions
for unsigned-long widths 32 and 64, using captured byte buffers with an explicitly
little-endian numeric serialization. It does not claim an arbitrary Linux pointer
ABI, executed 32-bit native ABI, bitmap subsystem integration, or kernel boot.

## Fixed definitions and the two different branches

The complete upstream files are pinned to gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The flat source lock contains 26 complete
files and 21 exact definition ranges, each with original bytes, SHA-256, Git blob,
mode and first line. It includes the complete type, word-width, rounding, errno,
copy and mask definitions used by this component.

- lib/bitmap.c, lines 800-846: the complete BITS_PER_LONG == 64 conversion region;
  bitmap_from_arr32 is at 807-821 and bitmap_to_arr32 at 830-844.
- include/linux/bitmap.h, lines 295-315: the 64-bit declarations and distinct
  32-bit macros. The latter call bitmap_copy_clear_tail, defined at 275-281,
  which calls bitmap_copy at 261-270.
- The header explicitly explains why casting an arr32 buffer into
  bitmap_copy_clear_tail is not safe for the 64-bit branch: it can access beyond
  the u32 array extent. The candidate preserves the distinct complete extents.

Let n be low32(raw_nbits), A = ceil(n/32)*4, and B = ceil(n/W)*(W/8).
For nonempty accepted requests the extent contract is:

| Export suffix | Source extent | Destination extent |
| --- | ---: | ---: |
| from_arr32_32 | A | A |
| to_arr32_32 | A | A |
| from_arr32_64 | A | B |
| to_arr32_64 | B | A |

For example, n=1 needs 4 source bytes and writes 8 destination bytes in the
64-bit from direction; the reverse requires a full 8-byte source word and writes
only 4 destination bytes. At n=65 the two extents are 12 and 16 bytes. A short
unused portion of a required source word is still rejected. The implementation
never substitutes the larger extent on the arr32 side.

Both upstream branches clear bits above n in the last destination element.
The 64-bit from direction also zero-extends an odd final u32 halfword.
The to direction writes only the final complete u32 element, preserving every
destination byte after A. At multiples of 32 that are not multiples of 64,
the to-branch UINT_MAX shift is zero, so it retains all 32 logical bits.
No destination suffix or guard byte is changed.

## Captured profile and admission order

Each export has parameters (readbuf, mutbuf, u64), parameter codes [6,7,1],
five flattened words, a u64 result, and read/write/trap effect mask 14.
Output argument index is 1; the four-export metadata size is 1,312 bytes.
There are no imports. The original ordinary Disjoint compiler profile is retained.

Source and destination are separate, stable, synchronous roots. The source is
read-only and the destination is an exclusive mutable borrow. Aliasing is rejected
by the typed source interpreter before its call counter advances; this interface
does not define in-place or partially overlapping C pointer behavior.

Admission is explicit and precedes every HIA byte load or store:

1. Validate the supplied byte views and exact unsigned u64 scalar carrier.
2. Require destination capture length at most 4,096 bytes, then source capture
   length at most 4,096 bytes. Oversize captures are rejected even for zero count.
3. Normalize the scalar to its low 32 bits. Zero succeeds without any data access.
4. For nonzero count, require n at most 32,768 before subtracting one or rounding.
5. Require the complete direction-specific destination extent, then the complete
   direction-specific source extent.
6. Copy the logical bytes, clear the logical tail, and zero destination padding.

Linux declares these functions void. This captured interface returns 0 on success
and encoded EINVAL, 18446744073709551594, on ordinary admission refusal.
A refusal preserves the complete destination allocation, including guards; the
complete captured input allocation remains unchanged for every ordinary request.
These bounded refusals add safety admission outside the source C function's domain.
They do not claim equivalence for huge unsigned-int values whose C rounding may
overflow, nonresident pointers, races, faults, devices or overlapping storage.

## HIA and independent model

There are four call-free functions, 48 blocks and 278 instructions. Each function
has 12 blocks; 32-bit profiles have 67 instructions and 64-bit profiles 72.
All block parameters and instruction targets are unique within their function.

The HIA checks both complete extents, then loads only V = ceil(n/8) logical bytes:
a copy loop handles the prefix, a masked final byte handles the tail, and a
zero-padding loop completes the destination extent D. This realizes the source
numeric conversion without reading irrelevant padding; it is not an assertion
that the C implementation emits the same sequence of memory reads.

The independent reference uses one whole little-endian integer, reduction modulo
2^n, and destination-sized serialization. The controls additionally use an
independent per-bit construction, both directions of round trips, changes to
irrelevant input padding, and full-buffer fixed literal outcomes. No reference
function imports or evaluates the HIA interpreter.

The preserved VM limits are 65,536 instructions and 8,192 blocks per call.
For admitted nonzero count:

- 32-bit profiles: 51 + V + 4D instructions.
- 64-bit profiles: 56 + V + 4D instructions.
- Every profile: D + 8 blocks, V byte loads, D byte stores.

At the cap these are 20,531 / 20,536 instructions and 4,104 blocks.
Zero requires 15 instructions and four blocks, with no memory events.
The exact ordinary refusal costs are recorded in the ABI. Checked-shift counts
are below 64 in the original HIA; the tail shift is between one and eight.
No compiler, shared native runner, native observer, GuardedRoot or resource limit
is changed by this source candidate.

## Planned source controls; no execution qualification yet

The 20 controls keep the complete six JSONL observation lists, raw u64 inputs,
full source/output roots and both guards, strict result/container/index types,
and original interpreter counters. They plan:

| Stream | Planned rows |
| --- | ---: |
| Original finite corpus | 2,784 |
| 128 literal vectors at offsets 0 through 7 | 1,024 |
| Per-bit, alias, extent, round-trip, padding, admission and cost properties | 9,068 |
| Scoped ordinary wrong-result mutants | 96 |
| Scoped parser refusal sources | 48 |
| Python, observer, pin and controlled nonreturn records | 244 |

The corpus has 696 original cases per export. The property suite exhausts every
possible first byte for each export at eight allocation offsets. Fixed vectors
include zero, 1, 7/8/9, 31/32/33, 63/64/65, 95/96/97, 127/128/129 and 192 bits,
distinct odd-halfword extents, upper-u64 aliases and unchanged suffix bytes.

There are 24 semantic mutants per export. Every one is required to return an
ordinary but incorrect value or complete output; an unrelated trap cannot count
as its witness. The eight deliberate empty replacements are precisely the
prefix-store and padding-store deletions for the four named exports. A future
PREP must allow only those exact label/function/old-text triples; all other
semantic replacements remain nonempty. The 48 malformed parser inputs are
scoped to one function each, with full mutated source text retained.

Strict observation controls include Boolean and floating-point impostors for
integer fields, both complete extents, return/counters/indices, malformed memory
event containers, and empty dict/string containers at zero count. These are
direct exact-type checks, not Python equality alone.

Four short-instruction-fuel, four deliberately stalled-loop block-fuel and four
checked-shift experiments account for 12 planned calls without returns.
The stalled mutant may repeatedly write its first byte before fuel exhaustion;
its record explicitly preserves that fact and is not an ordinary EINVAL refusal.
The expected full-suite census is 153 parses, 12,992 calls and 12,980 returns,
with zero internal calls. These counts are static plans until root executes
the frozen source-only stages and preserves their actual reports.

## Complete source lineage and reproduction boundary

The candidate has 55 declared files: nine component files, nine complete
positioned inverse fixtures, and 37 fixed inputs. The fixed inputs are 26 Linux
files, all nine complete published bitmap-bulk parent bodies, the 128-vector
literal fixture, and the retained toolchain lock.

The nine whole-file transforms contain 28 positioned edits:
HIA 7, reference 2, cases 2, typed VM 4, author 2, controls 8, ABI 1, lock 1,
and this document 1. Each carries complete old/new text and forward/reverse
whole-file equality. Twenty-two inherited helpers remain complete-body equal:
eight author, five typed VM, six controls, two reference and one case helper.
The component-specific source observation validator is explicitly updated for
the new mandatory input extent and V-load/D-store distinction.

Root may later stage these exact declared files in a fresh source root, validate
all pinned complete identities, and run the 20 methods through a separate
I/O/AST preparation and source-only auditor. No executable request or execution
authorization is supplied by this core document. This candidate has performed
no project test, HIA instruction evaluation, compilation, native load/call,
guest execution or main-branch write. Existing source qualifications remain
attached to their original bytes.
