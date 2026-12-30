# Bounded LE64 bitmap word access

`src/linux_bitmap_word_access_v1.hepta` provides four ordinary typed HIA exports:
`native_linux_bitmap_read64_v1`, `native_linux_bitmap_write64_v1`,
`native_linux_bitmap_get_value8_64_v1` and `native_linux_bitmap_set_value8_64_v1`.
The author and ABI bind the selected little-endian, 64-bit `unsigned long`
implementation of Linux bitmap field access. Existing bitmap implementations and
previously qualified native transport files remain unchanged.

## Admission and data

The bitmap and result are disjoint owned roots. HIA byte alignment is one; no
machine-word alignment is required for a HIA view. Metadata lengths must be at
most `INT64_MAX`. For a valid width of 1–64 bits, every original unsigned-long
word touched by the selected field must fit the bitmap view before any access.
This requires the complete first word and, for a crossing field, the complete
second word, including bytes outside the selected bits. Refusal returns the
unsigned encoding of `-22` and changes no bytes.

Read/get8 additionally admit an output view of at least eight bytes. They publish
the full value into its first eight bytes in little-endian order and return a
separate zero status. All output tails and enclosing bytes are preserved. Values
such as the refusal encoding, `UINT64_MAX` and bit 63 are data, not error states.
Write/set8 return zero and preserve all bitmap bits outside the selected field;
the second observed root is unused by those calls.

After metadata admission, zero or greater-than-64 widths take the selected
original implementation's no-access path: read emits zero and write changes
nothing. The original read API describes invalid widths as undefined. The read
result here qualifies only this pinned implementation's explicit zero branch,
not a general API guarantee. Get8 and set8 always use eight bits.

## Original C reference

`tests/linux_bitmap_value_v1_reference.py` validates the complete original Linux
source files and same-commit locks before copying twelve exact regions: the two
function definitions, two public macros, word/byte constants, masks, type and
compiler annotation dependencies. The original source commit is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The checked host bridge selects LE64 and unprofiled branch handling. Four ABI-only
wrappers invoke the unchanged `bitmap_read`, `bitmap_write`, `bitmap_get_value8`
and `bitmap_set_value8` definitions/macros. Read/get return actual unsigned-long64
scalars. Write/set return `void`; their Python observations must be `None`.
The reference builder records two byte-identical compilations, the actual
translation-unit dependency, compiler/tool identities, controlled child
environment, exact four exports and absence of external symbols or `DT_NEEDED`.

The native harness compares HIA output bytes with the actual C scalar; it never
compares that scalar with HIA's admission status. C does not receive an output
buffer. Its second observed root is genuinely unused and remains unchanged by
the reference function. In persistent sequences that root keeps its own history
through explicit caller updates; no C result-buffer stores are fabricated to
make it match HIA publication.

## Physical transport and protection

`tests/test_linux_bitmap_word_access_v1_native.py` uses the unchanged byte-pinned
UCS-2 sealed library loader, allocation owner and replay audit. All libraries are
loaded from fully sealed memfds. Complete file and loaded `.text` bytes are
checked around every actual call. The whole owning allocations, alignment
padding, canaries, argument words and actual return values are retained.

HIA uses the original logical bitmap bytes at their actual byte alignment. C gets
a separate aligned copy: its bitmap allocation reserves seven additional bytes,
and a recorded 0–7-byte inner offset makes the actual C view pointer 8-aligned.
Every padding byte is observed. Rows explicitly distinguish an aligned C
projection when HIA's pointer residue differs from an equally aligned disjoint
copy. Distinct physical roots, including all HIA-versus-C allocations, must not
overlap. This component does not qualify bitmap/result aliases.

In the protected child, bitmap mappings are read-only for read/get and writable
for write/set; output storage is writable. HIA's complete logical root ends at a
`PROT_NONE` page. C's complete padded owner ends at that page; depending on the
alignment projection, 0–7 recorded padding bytes can follow its logical bitmap.
Saved counts separately identify C calls whose logical bitmap also ends exactly
at the guard. The padding is not hidden or described as original bitmap bytes.

Raw metadata cases supply a null bitmap pointer and a real eight-byte HIA output
backing allocation. Their declared lengths can be synthetic, including maximum
64-bit values. Every admitted case takes a bitmap no-access width branch; all
valid-width cases refuse before bitmap access. Read can still publish zero into
the eight real output bytes when output metadata admits it. These cases do not
establish resident arrays spanning the synthetic lengths. Original C is skipped
for every raw case.

## Cases and original-tool compilation

The frozen catalog covers all 64 word offsets and widths 1–64, zero/all-one and
patterned writes, every byte value for eight-bit access, complete-word shortage,
short result views, nonzero logical offsets, high start/width bits and full u64
read carriers. Its ordering is checked in two actual Python hash-seed processes.
The additional 12-call sequence retains both physical roots on each side through
reads, writes, get/set, two refusals, no-access widths and three explicit caller
updates. Replay checks complete prior-after / caller-update / next-before
continuity, including the separate unused C result history.

The original Core/Disjoint toolchain compiles six modules: the correct source and
five declared incorrect variants. Each module gets two subject compilations, one
original prelink gate compilation and one actual gate call. All four exports of
every module must pass the unchanged complete-text stack policy at 65,536 bytes.
The original qualified tools and complete export graph are preserved.

The five incorrect sources drop the read bit offset, clear neighboring bitmap
bits, truncate get8's start, admit a partial original word, or truncate write's
width. Their actual call status and complete mutated bytes are checked against
independent declared incorrect outcomes. Every witness is physically safe. In
particular, the partial-word witness reads one real byte from a one-byte HIA view
and is distinguished from correct whole-word refusal.

## Saved replay and evidence

The native journal includes every complete before/after allocation, call attempt
and return. Saved verification regenerates the exact catalog, checks all source,
build, reference and campaign-local report identities, and validates physical
addresses, inner alignment offsets, mutable bytes, unchanged tails, scalar/void
returns, caller updates and C eligibility. Allocated C buffers remain observed
when a bounded refusal skips the reference call.

Changed saved-record controls exercise status/data confusion, unsigned carrier
loss, fabricated void returns or C output stores, read/write bytes, output tails,
alignment padding, unaligned C arguments, physical overlap, full-width metadata,
skipped-call claims, sealed text and retained histories. Three additional raw
controls alter map metadata, output metadata and the actual published output
bytes. These saved controls are distinct from the five compiled wrong subjects.

Top-level `--replay` is enclosed in the unchanged execution audit. It allows only
the original static decoder over the complete immutable text of the six bound
HIA libraries. Campaign and two-part verification require exactly 18 such decoder
processes. A successful replay must have zero rejected attempts, new target
loads/calls, compilers or guests, with its complete audit journal retained.

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_word_access_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_value_v1_reference.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow `.github/workflows/native-linux-bitmap-word-access-v1.yml` restores
the original compiler capsule, checks source/model/reference inputs, builds all
six variants, runs native/protected cases and audited replay, and retains complete
outputs on success or failure. Actual executed counts, stack requirements and
library identities belong to terminal reports and a separate validation receipt.

Retained evidence binds original absolute paths and external host runtime/tool
identities; it does not establish portable restoration without an executed
relocation test. Native access order is not claimed equivalent to C's whole-word
accesses. Default runtime adoption, kernel guest integration and complete Linux
replacement remain outside this component; full Linux acceptance remains **HOLD**.
