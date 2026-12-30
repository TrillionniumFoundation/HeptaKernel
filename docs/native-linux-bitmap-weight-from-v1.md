# Native HIA Linux bitmap interval weight

`native_linux_bitmap_weight_from64_v1` implements the selected generic LE64
`bitmap_weight_from` value contract. It counts the set bits in `[start,end)`
and preserves the original empty-interval return: when `start >= end`, the
result is `end`. The latter includes unsigned 32-bit values above the normal
nonempty bitmap limit.

## HIA boundary

The export takes one readonly byte view and two full unsigned 64-bit scalar
carriers. Its parameter codes are `[6,1,1]`, with `read,trap` effects (10).
Both endpoints independently normalize to their low 32 bits, matching the
original C `unsigned int` arguments. The native result is unsigned 64-bit;
the C reference really returns `unsigned long`, rather than a synthetic
success code or a Boolean count.

Admission and execution occur in this order:

1. Reject a complete capture larger than 4,096 bytes.
2. Normalize both scalar carriers to unsigned 32-bit values.
3. If `start >= end`, return the normalized `end` without reading memory.
4. For a nonempty interval, require `end <= 32768` and the complete terminal
   LE64 word extent, `8 * ceil(end / 64)` bytes.
5. Count only bits from `start` through `end - 1`.

Refusal returns encoded `-22`. This value is distinct from every successful
count or empty-interval result. All bytes in the complete readonly owner,
including bytes before and after the selected view, remain unchanged. HIA
uses checked byte loads and accepts unaligned captures; actual C calls use a
separate aligned projection of the same complete logical bytes. Padding used
for alignment is retained and verified independently from logical bytes.

The contract is a bounded synchronous value comparison. It does not assert
native load-order equivalence, concurrency, 32-bit `unsigned long`, default
kernel integration or whole-Linux acceptance.

## Original C reference

The reference binds Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its dedicated source lock retains
41 complete original files and 34 exact selected regions, including eight
complete function definitions. `bitmap_weight_from`, `bitmap_weight`,
`__bitmap_weight`, the generic software hweights, `GENMASK` and `unlikely`
dependencies remain byte exact. The only exported wrapper forwards the
aligned bitmap and the two unsigned endpoints to the original inline helper.

The selected profile is GNU C, little-endian LP64, without the optional fast
multiplier or branch tracing. The helper builds two separate identical
libraries, records the actual compiler commands and dependencies, and
requires one expected export with no undefined symbols or dynamic library
dependencies. Its saved verification reads the retained files without
compiling or loading the library again.

## Complete native campaign

The deterministic catalog plans the following actual native work. Successful
execution counts and artifact identities are established by the campaign
report and its saved replay.

| Group | Planned HIA calls | Purpose |
| --- | ---: | --- |
| Ordinary | 25,264 | All 256 unsigned bytes at 81 endpoint pairs, word edges, single-bit positions, view offsets, whole-word refusals and full-width carriers |
| Protected allocated captures | 84 | Readonly mappings, exact HIA logical ends at inaccessible pages, complete-word admission and no-access empty intervals |
| Retained owner | 10 | One continuing allocation per side with explicit caller updates between calls |
| Raw null metadata | 248 | Full-width metadata refusals and accepted empty intervals that require no load |
| Incorrect modules | 6 | Safe, distinct witnesses for zero empty returns, ignored starts, counted padding, raw endpoints and Boolean weights |
| Total | 25,612 | Every attempted HIA call has its own actual return and complete state record |

The six incorrect sources compile separately with the unchanged qualified
tools. The final seven-module build must retain 21 actual compiler processes,
seven original prelink gates, every complete export stack proof and the
original 65,536-byte stack limit. An incomplete build cannot qualify.

Each real invocation retains the exact ABI arguments, actual scalar return,
complete owner and canary bytes before and after, sealed library identity,
and independent attempt/return events. C calls are made only for admitted
original inputs; skipped calls retain an explicit absent return. Raw null
cases run in a separately owned protected worker and never fabricate a C
comparison. Aligned projections distinguish logical guard ends from any
honestly retained alignment padding.

The saved verifier regenerates the exact case sequence, checks all complete
bytes, explicit endpoint narrowing, C eligibility, actual library bindings
and retained-owner transitions. It changes saved observations to test these
checks. The audited replay permits exactly 21 original static decoders and
no new subject calls, C calls, library loads, HIA compilation or guests.

Run `tests/test_linux_bitmap_weight_from_v1_native.py` with `--build` and the
original `--core-compiler` / `--disjoint-compiler-dir`, then `--run` with that
build report, and finally `--replay` with the native report. Each operation
requires a fresh output directory. The workflow retains the complete output
on both success and failure. The final delivery directory is
`validation/native-linux-bitmap-weight-from-v1-20261230/`; its receipt and
archive distinguish preliminary reference checks from the fresh qualified
campaign. Publication of the workflow does not establish a hosted CI pass.
