# Bounded HIA Linux string utilities v1

This component implements skip_spaces, strim, sysfs_streq and strreplace in
[src/linux_string_util_v1.hepta](../src/linux_string_util_v1.hepta), tied to complete
Linux originals at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

HIA, the typed author, independent models and actual source interpretation are
complete. This is a SOURCE_ONLY publication. Native output, original-C execution,
machine stack measurements and kernel adoption require subsequent actual evidence.
Full Linux acceptance remains HOLD.

## ABI and admission

| Export | Logical kinds | Physical words | Effects | Result |
| --- | --- | ---: | ---: | --- |
| native_linux_skip_spaces_v1 | readbuf [6] | 2 | 10 | First nonspace or original NUL offset |
| native_linux_strim_v1 | mutbuf [7] | 2 | 14 | Leading offset after trimming |
| native_linux_sysfs_streq_v1 | readbuf, readbuf [6,6] | 4 | 10 | Zero or one |
| native_linux_strreplace_v1 | mutbuf, u64, u64 [7,1,1] | 4 | 14 | Zero, representing the original pointer |

Effects 10 are read/trap; 14 are read/write/trap. The complete
[ABI](../compatibility/native-linux-string-util-v1-abi.json) checks every original
full u64 view length against 1..4096 and requires an in-view first NUL.
sysfs_streq checks both shapes before any data access, then scans left followed
by right. Shape refusal returns u64(-256), exactly 18446744073709551360, without a
load or store. Missing NUL returns the same refusal without stores.

Read-only roots remain stable; mutable roots are exclusively owned; sysfs roots
are disjoint. Original NUL suffixes and enclosing bytes outside admitted writes
remain unchanged. Bounded admission requires a NUL even where unbounded C might
incidentally return before encountering one.

## Exact Linux semantics

The fixed ctype table classifies bytes 9, 10, 11, 12, 13, 32 and 160 as whitespace.
Byte 0x85 is not whitespace. Classification uses unsigned bytes, independently of
host locale or Unicode rules.

skip_spaces returns the first nonspace position or the original first NUL,
preserving the whole root.

strim performs zero stores for an empty string. Every nonempty string receives
exactly one zero store at the exclusive end after trimming trailing whitespace.
It then returns the leading-space offset and does not move bytes. With no trailing
whitespace it still stores at the existing NUL. With all whitespace it stores at
offset zero and returns zero; other original whitespace remains in the suffix.

Original C strim forms s - 1 on the all-whitespace path. Its future reference must
pass s after at least one retained prefix byte within the same actual C array
object. A nearby allocation or an integer-wrapping flag does not supply that
pointer domain. HIA checks end > 0 before subtraction and uses nonnegative offsets.

For first-NUL prefixes A and B, sysfs_streq accepts exactly A == B, A == B + LF,
or B == A + LF. This is symmetric and not transitive: x relates to x-LF, and x-LF
to x-LF-LF, but x does not relate to x-LF-LF. CR, general whitespace and multiple
extra LFs are not stripped. Both roots are unchanged.

strreplace projects each raw u64 selector to its low eight bits and stores at
every matching original position before the original NUL. Same-byte replacement
still stores. Old byte zero never matches. New byte zero does not stop later
original positions: 61 62 61 00 becomes 00 62 00 00 for old 0x61/new zero. Return
zero represents the original pointer, not a count or terminal cursor.

## Source binding

The complete source contains nine functions, 58 blocks and 210 instructions,
including stores and terminators. Calls are acyclic with depth at most three.
The author accepts only the complete correct template and three explicit wrong
templates; the ABI additionally requires the correct one. Types, effects, local
operands, unique definitions, edges, calls and reachability are checked.

The 10,075-byte typed parser/generator region is identical to its frozen helpers
parent. Five private helpers have only declared namespace/name/read-only-type
transformations. The source lock binds complete originals, exact function ranges
and full framework donor files. The author rejects 26 malformed sources, including
20 controls requiring a typed-parser rejection.

| Export | Instruction budget | Conservative ABI bound | Load budget | Store budget |
| --- | ---: | ---: | ---: | ---: |
| skip_spaces | 200,000 | 184,832 | 8,192 | 0 |
| strim | 350,000 | 328,704 | 12,288 | 1 |
| sysfs_streq | 200,000 | 164,352 | 16,384 | 0 |
| strreplace | 150,000 | 131,584 | 8,192 | 4,095 |

These interpreter limits do not measure machine stack. Existing options/helpers
limits and the 65,536-byte native stack policy are unchanged.

## Independent models and actual source execution

[Independent models](../tests/linux_string_util_v1_cases.py) import no HIA parser,
compiler or native target. They use immutable NUL prefixes, ctype-table stripping,
equality/concatenation and replacement positions selected before writes.
Literal checks cover emptiness, all whitespace, 0xa0/0x85, repeated LFs, same-byte
writes and replacement by zero.

The complete ctype-parent JSON is retained unchanged. Only its original 256-entry
ctype table is used; its unrelated command-line KUnit vectors contribute zero new
tests or executions.

[The evaluator](../tests/linux_string_util_v1_source_eval.py) preserves the
4,512-byte parent instruction core. One-view entries receive one actual Python
bytearray; sysfs receives two. Full u64 selectors remain distinct from low-byte
projections. Every load retains its root tag, little-endian 16-bit index and byte.
Every store retains before/after bytes, instruction number and preceding-load
ordinal. Ordered replay reconstructs the complete actual post-call roots.

| Actual observation | Count |
| --- | ---: |
| Ordinary correct source calls | 3,822 |
| Correct calls preserving the same allocations | 21 |
| Separately executed wrong-source witnesses | 3 |
| Total completed source calls | 3,846 |
| Attempt/return records | 7,692 |
| Separate caller-update events | 6 |
| All event records | 7,698 |
| Unique lossless compressed load traces | 2,723 |
| Compressed trace bytes | 394,001 |
| Frozen unchanged inputs | 16 |

Six reuse sequences retain root identities across repeated trimming, inserted-NUL
replacement and caller restoration, refusal/recovery, offset views, dual-root
updates and the nontransitive sysfs relation. Caller updates alter only named
roots and never resize or replace allocations.

| Export | Observed maximum instructions | Loads | Stores | Call depth |
| --- | ---: | ---: | ---: | ---: |
| skip_spaces | 143,354 | 8,191 | 0 | 3 |
| strim | 143,363 | 8,191 | 1 | 3 |
| sysfs_streq | 118,807 | 16,382 | 0 | 2 |
| strreplace | 81,930 | 8,191 | 4,095 | 2 |

Cases cover all 256 classification/selector bytes, full u64 selector projections
and lengths, in/out-of-view NULs, lengths through 4096, alignments and complete
enclosing canaries. Wrong variants trim at the old NUL, use the new selector for
matching, or accept a non-LF sysfs suffix; each produced its exact distinct result.

Actual job 1a2c3911ace-49c7-19f18 exited zero, with complete 854-byte stdout and
empty stderr. Its report is 23,259 bytes, SHA256
6f51170ee62d014f6a95db7b81df5528bac4e9dc42882d414338f2fa9258f08d.
The complete call journal is 1,271,709 bytes, SHA256
ebb36ea24455eb31d2d3fc445160ddb5a6c6a1c7f1816ba2914faa98a5af476a.
The event journal is 1,219,741 bytes, SHA256
be2a9dc373aab8079b9556c3c6cf7fc5ffa590456b650b09860dcb7cd03b591c.

Compiler, native HIA, original-C, target-library and guest calls are zero here.
Model original_entries fields predict reference entry; they do not count executed C.

## Reproduction

Use Python assertions and fresh output directories, from the repository root:

~~~sh
python3 tools/author_linux_string_util_v1.py --check
python3 tests/linux_string_util_v1_source_eval.py --preflight --output build/string-util-source-preflight
python3 tests/linux_string_util_v1_source_eval.py --output build/string-util-source-eval
~~~

The evaluator blocks compiler, child-process, target-library and network calls.
Reports bind every Python dependency, HIA, ABI, lock, original and donor before
and after execution. Source and JSON integer text is retained without a
floating-point round trip.

## Next qualification boundary

Bind the exact C regions and strim array-prefix domain; compile the correct and
three wrong HIA variants with established subject/admission compilers; verify all
four static export paths; then retain full native differential, alignment, reuse
and protected-page observations. Independent saved replay and artifact readback
follow the actual campaign. Kernel consumers remain separate integration work.
