# Bounded Linux bitmap / arr64 conversion, version 1

This is an unexecuted source candidate for four explicit numeric value profiles.
It implements the fixed bitmap_from_arr64 and bitmap_to_arr64 definitions for
unsigned-long widths 32 and 64. Captured buffers use explicit little-endian
numeric serialization. This is not an arbitrary Linux pointer ABI, an executed
32-bit native ABI, bitmap subsystem integration, or kernel boot.

The parent is the complete frozen bitmap-arr32-v1 candidate, which has not yet
run. Its source objects are retained unchanged. The current repository inventory
at commit eafc63447c23148ea6c947d4ffbae04544cf95f4 has no arr64 component.
No earlier source, native or machine qualification is transferred to this candidate.

## Fixed Linux definitions

The source lock binds complete upstream files to gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Its flat eight-key schema records
29 complete files and 32 exact definition ranges, with bytes, SHA-256, Git blob,
mode and first line. The original 26 Linux files from the arr32 parent are
unchanged. Three additional complete files record the C GENMASK_ULL support:
include/linux/overflow.h, include/linux/compiler.h and include/linux/build_bug.h.

- lib/bitmap.c, lines 848-901, is the complete BITS_PER_LONG == 32 arr64 region.
  bitmap_from_arr64 is at 855-876; bitmap_to_arr64 is at 885-899.
- include/linux/bitmap.h, lines 317-329, declares the 32-bit functions and
  supplies the 64-bit macros. Both macros call bitmap_copy_clear_tail,
  defined at 275-281; bitmap_copy is at 261-270.
- The source lock includes BITMAP_LAST_WORD_MASK, BITS_TO_LONGS, the u64 aliases,
  GENMASK_ULL and its unsigned maximum/constant-check definitions. It is a
  bounded numerical source record, not a complete C preprocessor include closure.

Let n = low32(raw_nbits), A = 8 * ceil(n/64), and B = (W/8) * ceil(n/W).
For accepted nonempty requests the complete extent contract is:

| Export | Source extent | Destination extent |
| --- | ---: | ---: |
| native_linux_bitmap_from_arr64_32_v1 | A | B, W=32 |
| native_linux_bitmap_to_arr64_32_v1 | B, W=32 | A |
| native_linux_bitmap_from_arr64_64_v1 | A | A |
| native_linux_bitmap_to_arr64_64_v1 | A | A |

At n=1 or n=32 the two 32-bit extents are 8 and 4 bytes. At n=33 they
are both 8; at n=65 they are 16 and 12. Complete source words are required
even when some high bits do not contribute to the result.

### 32-bit conversion functions

The from direction reads a complete u64 element on every loop iteration.
It first writes its low 32 bits and writes its high 32 bits only if the remaining
bit count is greater than 32. The final bitmap word is masked when n modulo32
is nonzero. Therefore an odd final bitmap word occupies only four destination
bytes, despite requiring eight bytes for the corresponding source u64.

The to direction reads one or two complete 32-bit bitmap words per output u64.
The first assignment zero extends the low word; a second word is ORed into the
high half only when it exists. The final output u64 is masked when n modulo64
is nonzero. At n=32 an unpaired bitmap word is therefore zero extended into
eight output bytes; at n=64 the complete two words are retained.

The from function uses a signed int loop variable initialized from unsigned int
nbits. This component models only zero or the admitted positive range through
32,768. It does not claim the same behavior for arbitrary full-u32 values,
implementation-defined signed conversions or unsafe pointer operations.

### 64-bit macro path

Both names use bitmap_copy_clear_tail. The source and destination each require
A bytes, with the logical tail cleared in the last unsigned-long word.
The common mathematical result does not erase the different 32-bit functions
or their unequal source and destination extents.

## Captured ABI and admission order

Every export takes (readbuf, mutbuf, u64), parameter codes [6,7,1], five
physical words, a u64 result, and read/write/trap effect mask 14.
The mutable output is argument 1. Four-export metadata size is 1,312 bytes.
There are no imports, compiler changes, native observer changes or shared-runner
registrations. The existing Disjoint toolchain profile is retained byte for byte.

The source is a stable read-only root and the destination a separate exclusive
mutable root. The typed source interpreter rejects aliasing before advancing
its call counter. This profile does not define overlapping C pointer behavior.

Admission precedes every ordinary data load and store:

1. Validate byte views, independent roots and the exact unsigned-u64 carrier.
2. Require destination capture length at most 4,096 bytes, then source capture
   length at most 4,096 bytes. Oversize captures are rejected even for zero count.
3. Normalize raw_nbits to low32. Zero succeeds with no data access or writes.
4. Require a nonzero count at most 32,768 before subtraction and rounding.
5. Require the complete direction-specific destination extent and then the
   complete source extent.
6. Preserve logical bits, clear the logical tail, and zero destination padding
   through its complete extent. Preserve every later byte and both guards.

Linux declares these functions void. The captured interface returns zero for
success and encoded EINVAL, 18446744073709551594, for an ordinary refusal.
All ordinary refusals preserve the complete output root. All ordinary requests
preserve the complete read-only source root. Device memory, races, faults,
arbitrary pointers and partially overlapping ownership are outside the profile.

## HIA, limits and independent reference

The four call-free HIA functions contain 48 blocks and 278 instructions.
Each has 12 blocks. The 32-bit functions have 72 instructions each; the
64-bit functions have 67. SSA definitions are unique across each function.

Every function/block parameter list and every jump argument list is constrained
against the fixed compiler source 23502affa36632f440ba2b7fa624c87863a9b0b6.
The compiler's typed-list limits are 16; this candidate additionally enforces a
maximum of 16 physical words. Actual maxima are seven typed parameters or
arguments and nine physical words. The author checks these limits, and four
author-only negative sources distinguish excessive typed/physical block and
jump lists without adding VM calls or parses.

The implementation loads only V = ceil(n/8) logical bytes after requiring the
complete input extent. A prefix loop, one masked byte and a zero-padding loop
produce D destination bytes. This is a numerical conversion, not a claim of the
same individual C load width or access trace.

For a successful nonzero request:

| Profile | Instructions | Blocks | Memory events |
| --- | ---: | ---: | --- |
| 32-bit words | 56 + V + 4D | D + 8 | V byte loads, D byte stores |
| 64-bit words | 51 + V + 4D | D + 8 | V byte loads, D byte stores |

The maxima are 20,536 and 20,531 instructions, with at most 4,104 blocks.
Zero costs 15 instructions and four blocks. Exact ordinary refusal costs are
recorded in the ABI. Checked shifts in the original source use counts below64;
the final byte mask shifts by one through eight.

The preserved VM budgets are 65,536 instructions and 8,192 blocks. No budget
is increased. The full typed interpreter functions are inherited unchanged.
Its controlled stalled-loop experiment may store the first byte before exhausting
block fuel; that deliberate nonreturn is not an ordinary EINVAL refusal.

The independent reference converts a complete captured byte string to an
unsigned integer, reduces modulo 2^n and serializes to the direction-specific
destination size. The controls also construct results one bit at a time,
round-trip both directions and vary irrelevant source padding. Neither oracle
imports or evaluates the HIA interpreter.

## Planned source controls

All 20 methods remain source-only. They retain six original JSONL lists,
complete raw u64 input words, both full allocation roots and their guards,
strict JSON/container/index types and exact interpreter counters.

| Stream | Planned rows |
| --- | ---: |
| Finite source corpus, 696 per export | 2,784 |
| 128 fixed literal vectors at offsets 0 through 7 | 1,024 |
| Per-bit, low32 alias, extent, round-trip, padding, admission and cost properties | 9,068 |
| Scoped ordinary wrong-result mutants | 96 |
| Scoped malformed parser sources | 48 |
| Python, observer, pin and controlled-nonreturn records | 244 |

The fixed vectors cover zero, 1, 7/8/9, 31/32/33, 63/64/65, 95/96/97,
127/128/129 and 192 bits, upper-u64 aliases, unequal complete extents and
unchanged suffixes. Every literal result is stored as full output bytes.
Decimal raw-u64 words are preserved without a floating-point conversion.

There are 24 numeric mutants per export. Each must return an ordinary but
wrong status or complete output; an unrelated trap is not a distinguishing
witness. Array rounding/unit changes have dedicated complete or short-extent
witnesses. The eight empty replacements are exactly the prefix-store and
padding-store deletions, two for each named export. A future preparation stage
must retain the exact label/function/old-text allowlist for those deletions.

Twelve parser refusal cases per export preserve their complete mutated source.
Strict observation controls cover Boolean and floating-point impostors, both
required extents, invalid memory event fields, and empty dict/string containers.
The original observation validator is preserved in full.

Four short instruction-fuel calls, four deliberately stalled block-fuel calls
and four checked-shift experiments account for twelve planned calls without
returns. The planned census is 153 parses, 12,992 calls, 12,980 returns and zero
internal calls. The four author list-limit checks do not enter the VM.
All counts are plans until root executes the frozen stages.

## Full source lineage and reproduction boundary

There are 58 declared files: nine component files, nine positioned whole-file
inverse fixtures and 40 fixed inputs. Fixed inputs comprise 29 complete Linux
files, all nine complete arr32 parent bodies, 128 literal vectors and the
unchanged toolchain lock.

The nine complete transforms contain 20 positioned edits: HIA5, reference3,
cases1, typed VM1, author2, controls5, ABI1, lock1 and document1.
Each records complete old/new text and validates both whole-file directions.
Twenty-nine inherited functions remain exact: eight author helpers, seven
typed interpreter functions, ten control helpers including the full strict
observer, two reference helpers and both corpus functions.

The arr32 parent is a frozen, unexecuted candidate. Its bodies and existing
qualified ancestors are not changed, and their historical qualifications do
not become arr64 results. This core performs no project tests, HIA execution,
compilation, native load/call, guest execution or main-branch write.

Root may later stage the complete declared files in a fresh source workspace,
check all pinned identities, and run these 20 methods through separately
reviewed pure I/O/AST preparation and source auditing. An outer executable
request and execution authorization are not supplied by this core document.
