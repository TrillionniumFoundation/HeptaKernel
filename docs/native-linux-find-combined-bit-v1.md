# Standalone native HIA combined bitmap search v1

This component implements four ordinary HIA functions for the next set bit of
`lhs & rhs` or `lhs & ~rhs`. It covers little-endian 32-bit and 64-bit bitmap
word layouts. Its qualification concerns a closed native component loaded on
Linux x86-64. Guest execution, default runtime integration, and full Linux
acceptance remain outside this component; the report retains
`full_linux_acceptance: HOLD`.

The historical find-bit source, source locks, adapters, reports, and toolchain
qualifications remain unchanged. The new ABI returns the position directly and
uses two shared read views, rather than the historical find-bit output view.

## Recorded r3 qualification

The final campaign is retained at `/tmp/HeptaKernel-combined-bit-2f3b-r3`.
Its native campaign, protected worker, saved replay, and shared regression
suites all passed against the frozen loader-aware helper. The current source
inputs match the source snapshot captured by that campaign.

| Evidence | Observed result |
| --- | --- |
| Ordinary native calls | 73,004 |
| Comparisons with the locked Linux C routines | 63,955 |
| Ordinary bounded-shape refusals | 7,551 |
| Protected-memory calls | 3,048 |
| Separately compiled incorrect implementations detected | 8 of 8 |
| Saved-replay tests | 36 passed; 37 altered-evidence variants rejected |
| Shared stack tests | 8 passed |
| Shared oracle tests, 32-bit word library | 31 passed; 92 refusals and 3 admissions |
| Shared oracle tests, 64-bit word library | 31 passed; 92 refusals and 3 admissions |
| Maximum derived stack requirement | 11,152 bytes of the 65,536-byte budget |

The protected calls comprise 768 ordinary guard cases, 644 shared-allocation
alias cases, 980 inaccessible-pointer cases, 16 protected-prefix cases, and
640 protected-padding cases. Replay and both shared regression suites record
zero new subject executions, compilations, and library loads.

The HIA source is 18,497 bytes, with SHA-256
`9a88d42fceae7b0a48e13ba857177a4dce7bc806465ddc66e721485f3c2843fd`.
The captured shared helper has SHA-256
`f5b695232421855524ccd2d09fa9f31c1352621bc898ca08f5759a1f04b3a833`.
The reports retain the complete runner, corpus, author, checker, source, and
helper identities rather than relying on these two summary fingerprints.

The directory includes `report.json`, `build/report.json`, ordinary and
protected journals, all eight mutation build directories, `replay/report.json`,
and actual process receipts and stdout/stderr logs for native execution,
replay, stack testing, and each oracle test run. Earlier probe, v1, and v2
attempts remain preserved separately; their reports were not rewritten to
match later runner or helper changes.

## ABI and admission

| Export | Word size | Selection |
| --- | --- | --- |
| `native_linux_find_next_and_bit32_v1` | 4 bytes | `lhs & rhs` |
| `native_linux_find_next_andnot_bit32_v1` | 4 bytes | `lhs & ~rhs` |
| `native_linux_find_next_and_bit64_v1` | 8 bytes | `lhs & rhs` |
| `native_linux_find_next_andnot_bit64_v1` | 8 bytes | `lhs & ~rhs` |

Every export has the logical signature
`(lhs:readbuf, rhs:readbuf, nbits:u64, offset:u64) -> u64` with `read,trap`
effects. The machine arguments are `lhs_address`, `lhs_byte_extent`,
`rhs_address`, `rhs_byte_extent`, `nbits`, and `offset`: exactly six register
words. There are no mutable arguments, imported symbols, or output buffers.
The two views may coincide or overlap, including at unaligned addresses.
Their ordinary memory must remain stable during a call.

Bit numbering is least significant bit first within each byte. The success
result is the smallest selected bit position at or above `offset` and below
`nbits`. If none exists, the result is `nbits`.

Both scalar arguments retain all 64 bits in both layouts. The 32-bit layout
does not narrow the count or offset to an i386 `unsigned long`.

Admission occurs before all memory loads, including the no-search shortcut:

1. Each declared byte extent must be at most `INT64_MAX`.
2. Each view must contain the complete word capacity required by `nbits`:
   `(nbits // word_bits + (nbits % word_bits != 0)) * (word_bits // 8)`.
3. Once those checks pass, `offset >= nbits` returns `nbits` without a load.
4. Otherwise, scanning begins at the byte containing `offset`.

A rejected shape returns the existing ordinary-primitive invalid sentinel
`18446744073709551360`, the unsigned representation of `-256`. An insufficient
view remains invalid even if its offset is already beyond the count. An empty
bitmap with admitted extents returns zero without a load.

Since `nbits` is a full unsigned 64-bit scalar, a valid result for an enormous
declared bitmap can numerically equal the invalid sentinel. The declared shape
distinguishes those cases. The tests exercise this explicitly without claiming
that such an enormous resident bitmap was allocated or scanned.

## Arithmetic and read bounds

The HIA capacity calculation uses a right shift, a remainder mask, and a
conditional increment. It never adds `word_bits - 1` to `nbits`, and never
multiplies an unchecked view extent by eight. At `UINT64_MAX`, the rounded word
count is at most `2^59` for the 32-bit layout or `2^58` for the 64-bit layout;
both require exactly `2^61` bytes. Those intermediate values fit in `u64`.

The implementation combines individual bytes and searches their nonzero
candidate bits. This preserves the word-layout semantics while allowing the
read footprint to exclude unused final-word bytes. The first candidate byte
is masked below the starting offset. A candidate beyond `nbits` is clamped to
`nbits`. Only a nonzero candidate reaches the bit-scan loop.

An empty candidate advances the byte index only while the next index is at
most `(nbits - 1) // 8`. This subtraction is reached only after establishing
`offset < nbits`, so `nbits` is positive. The byte index and its increment fit
in `u64`, as does reconstruction of any candidate bit position.

For an actual search, the only possible byte reads are from `offset // 8`
through `(nbits - 1) // 8`, stopping when a match is found. There are no loads
from an earlier byte, unused complete bytes in the last word, or an additional
word. The containing byte necessarily includes bits outside a partial byte;
those bits cannot affect the returned position.

## Independent model and exact Linux reference

`tests/linux_find_combined_bit_v1_cases.py` supplies a bit-by-bit Python model
independent of the author and HIA text. It uses Python's unbounded arithmetic
for the rounded-capacity formula, then tests individual input bits. It does not
assemble words or reproduce the native byte-scan loop.

The C oracle uses the existing lock at
`compatibility/native-linux-find-bit-v1-linux-source-lock.json`, identifying
Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The runner verifies the
complete locked copies of these files before extracting definitions:

- `tests/linux_reference/find_bit_locked/lib/find_bit.c`
- `tests/linux_reference/find_bit_locked/include/linux/find.h`
- `tests/linux_reference/find_bit_locked/include/linux/bitmap.h`
- `tests/linux_reference/find_bit_locked/include/asm-generic/bitops/__ffs.h`

The compiled reference contains the actual `FIND_NEXT_BIT`,
`BITMAP_FIRST_WORD_MASK`, `_find_next_and_bit`, `_find_next_andnot_bit`, and
`generic___ffs` definitions. The public header's combined-search definitions
are also located and checked. The oracle executes the out-of-line routines;
it does not claim to compile a full Linux include or Kconfig closure.

The 64-bit oracle retains the locked `unsigned long` definitions. A separate
32-bit word oracle mechanically substitutes `uint32_t` for `unsigned long`
and `UINT32_MAX` for `~0UL`, retaining the same search algorithm and generic
first-set-bit routine. It is an x86-64 C library specialized to 32-bit words,
not execution of an i386 binary. Both variants check word size and host byte
order at compile time. Neither uses a libc search substitute.

Before loading a C oracle, and again during saved replay, the runner calls the
shared `native.inspect_oracle_library(path, expected_exports)` API. This is a
data-only structural check for little-endian ELF64, x86-64 `ET_DYN`, and the
expected defined callable dynamic exports within executable text. The runner
saves a serializable admission receipt alongside the library identity. A
file hash and a recorded compiler output path alone do not admit an oracle.
The shared admission also binds the section metadata to loader-visible
`PT_LOAD` and `PT_DYNAMIC` mappings, dynamic table pointers, and symbol lookup
hash tables. The shared oracle regression suite can be run against each saved
word-layout library without compiling or loading it.

The native HIA result is compared with C only for admitted inputs whose count
and offset are representable in that oracle's word width. Rejected shapes and
full-width 32-bit-layout scalar extensions are checked against the independent
model and protected-memory cases; they are not mislabeled as Linux C calls.
The C harness uses separate, aligned copies of the full input roots.

## Native corpus and memory observations

The ordinary corpus contains 73,004 calls, split into 14,287 calls for each
32-bit export and 22,215 for each 64-bit export. It includes:

- All pairs of four-bit values, counts from zero through four, and offsets
  from zero through five.
- Every count and offset through two words, with empty, dense, alternating,
  and tail-only candidates.
- Every singleton bit through three words, with adjacent count and offset
  boundaries.
- Each independently short input extent, complete-word rounding boundaries,
  extra trailing bytes and words, and full unsigned 64-bit scalar shapes.
- A fixed-seed randomized corpus for every export and all 64 combinations of
  input-address offsets modulo eight across the ordinary campaign.

Each ordinary observation saves the complete initial and observed backing
allocation for both HIA inputs, including their payloads and canaries. Eligible
C calls likewise save both complete roots and their actual return value.

A separate process executes the protected corpus, with core dumps disabled:

- Both views reside in read-only mappings ending exactly at `PROT_NONE`
  pages. Empty, last-bit, tail-only, and dense searches exercise both layouts.
- Identical and partially overlapping views share one read-only allocation;
  the complete allocation is observed once.
- Inaccessible pointers exercise shape refusal and valid no-search cases,
  including lengths, counts, and offsets near `UINT64_MAX`.
- A whole inaccessible prefix lies before an admitted starting offset.
- Inaccessible final-word padding lies immediately after the last byte that
  can contribute a result. The declared capacity is still a complete word;
  this deliberately stricter read-footprint probe proves that unused padding
  is not touched.

Every accessible byte of each protected mapping is saved before and after the
call. Guard pages themselves are inaccessible and are not represented as
observed bytes. Reports include the exact protected-process command, status,
stdout, stderr, page size, trace identity, and category counts.

## Build, replay, and mutation evidence

The existing `tests/hia_primitives_native.py` builds with the pinned native HIA
Disjoint and Core compilers. It compares two subject compilations, checks the
closed x86-64 ELF and six-word signatures, applies native prelink admission,
checks linked text and ABI metadata, derives per-export stack requirements
against the 65,536-byte budget, and validates loaded text before and after
execution. This component does not modify that shared utility or its policy.

The campaign saves a source snapshot, source identities, build report, C
source and library identities, compressed ordinary and protected journals,
process receipts, and eight separately compiled incorrect implementations:

| Mutation | Witnessed defect |
| --- | --- |
| `and-became-or32` | OR admits a bit absent from the intersection |
| `andnot-missing-complement64` | AND replaces ANDNOT |
| `andnot-swapped-operands32` | Operand order is reversed |
| `missing-head-mask64` | A bit preceding the offset is returned |
| `missing-tail-clamp32` | An unused tail bit is returned |
| `partial-word-admitted64` | An incomplete word extent is accepted |
| `count-narrowed-to32` | A large count is silently narrowed |
| `offset-narrowed-to32` | A large offset is silently narrowed |

Each mutation has its own compiled object, prelink/build report, actual result,
complete root observations, independent expected result, and loaded-text
check. Mutation builds export only the function under test. They never replace
the production source.

`--verify-only` reconstructs every expected ordinary and protected observation,
verifies the source snapshot and saved artifact identities, checks the exact C
extraction and compiler command, re-derives the stack bounds from ELF text,
and verifies all mutation witnesses. It performs no subject compile, library
load, or native call. ELF disassembly for stack reconstruction remains part of
verification.

The shared verifier requires the freshly resolved host GNU `objdump` identity
before invoking a decoder. Saved reports cannot substitute their subject
library or compiler as the decoder. The existing eight-test shared stack suite
checks this restriction, including direct stack reconstruction.

The replay suite explicitly blocks native loading and compilation. It checks
the accepted report, then saves rejected variants that alter results, numeric
types, root bytes, oracle observations, row completeness/order, protected
aliases and mappings, source snapshots, scope claims, and derived stack
bounds. Its altered journals and reports have updated identities, so a
rejection cannot rely solely on an obsolete file hash. The suite retains its
own report and rejection reasons in a fresh output directory.

Eight additional refreshed-identity oracle controls substitute plain text,
the wrong word-layout oracle's exports, a relocatable ELF type, the wrong
machine type, a non-callable dynamic symbol, absent program headers,
a non-executable `PT_LOAD`, or a null `DT_SYMTAB`. They update both the library
identity and recorded output path and must still fail structural admission.

A passing campaign is valid only for the exact runner, author, corpus, replay
checker, source, and helper identities captured in its source snapshot. A
change to a captured input requires a fresh campaign. Existing reports are
preserved rather than overwritten.

## Standalone commands

Run from the repository root. Use fresh output paths for each execution and
replay campaign. The unique make fragment works independently of the shared
Makefile and CI configuration.

```bash
make -f tools/linux_find_combined_bit_v1.mk test-linux-find-combined-bit-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER=/tmp/HeptaKernel-toolchains-2f3b/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/tmp/HeptaKernel-toolchains-2f3b/runtime-v1/profiles/disjoint \
  LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT=/tmp/HeptaKernel-combined-bit-2f3b-native-fresh

make -f tools/linux_find_combined_bit_v1.mk verify-linux-find-combined-bit-v1-native \
  LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT=/tmp/HeptaKernel-combined-bit-2f3b-native-fresh

make -f tools/linux_find_combined_bit_v1.mk test-linux-find-combined-bit-v1-replay \
  LINUX_FIND_COMBINED_BIT_NATIVE_OUTPUT=/tmp/HeptaKernel-combined-bit-2f3b-native-fresh \
  LINUX_FIND_COMBINED_BIT_REPLAY_OUTPUT=/tmp/HeptaKernel-combined-bit-2f3b-replay-fresh
```

The author supports `--check`, `--patch`, or application through `apply_patch`.
The native runner also accepts `--build-report` to reuse an already verified
build with identical source and exports; the complete retained build directory
must remain available. The default native make target performs a fresh build.
