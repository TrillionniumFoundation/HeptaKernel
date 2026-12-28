# Native Linux substring search

`src/linux_substring_v1.hepta` implements `native_linux_strstr_v1` and
`native_linux_strnstr_v1` with the pinned generic Linux `lib/string.c` behavior.
Both take stable, accessible, read-only borrowed haystack and needle views;
`strnstr` additionally takes the complete u64 search count. Read-only aliasing
is supported. Results are byte offsets, `UINT64_MAX` for no match, or the
distinct sign-extended `-256` when a required read escapes its declared view.
Both extents must be at most `INT64_MAX` before payload access.

## Search semantics

The needle must contain a NUL within its view. An empty needle returns offset
zero without reading the haystack. For a nonempty needle, `strstr` requires a
haystack terminator and searches only the preceding string.

The pinned Linux `strnstr` searches candidate byte windows within its count.
It does **not** stop at a haystack NUL: searching `a\0b` for `b` with count three
returns offset two. A count shorter than the needle returns no match without
reading haystack bytes. Otherwise each comparison checks the demanded byte
before loading it; an earlier match or mismatch does not demand unused bytes.
Full-width counts are never narrowed. The implementation checks offset addition
before loads and all loops preserve the admitted view bounds.

The independent Python oracle uses byte-sequence search and partial-suffix
classification, rather than reproducing the HIA comparison loop. Twelve fixed
facts distinguish empty patterns, unterminated inputs, embedded NULs, overlapping
matches, partial windows and high counts. A separate C library compiles the exact
locked Linux `strlen`, `memcmp`, `strstr` and `strnstr` definitions with builtin
and loop-to-library substitutions disabled. Refused inputs do not enter the
unbounded C oracle.

## Executed qualification

The selected run3 records **39,338 ordinary HIA calls**, including 48 aliased-view
calls, and **23,599 pinned Linux C comparisons**. The corpus includes every pair
of strings over the three-byte alphabet `{NUL, a, b}` through lengths four and
three, every byte value, deterministic variable inputs, all eight alignments,
64 KiB roots, and complete u64 count boundaries. Complete backing allocations
and guards are compared before and after each call.

A separate process performs **653 additional HIA calls** against actual read-only
mappings ending at `PROT_NONE` pages and inaccessible-pointer shape checks.
The selected production total is **39,991**. Four separately compiled incorrect
implementations are detected: NUL-limited `strnstr`, a false empty-pattern result,
accepting an unterminated `strstr` haystack, and 32-bit count truncation. Their
four calls have separate attribution.

The two deterministic native compilations have 5,345 text bytes and 672 ABI
bytes. The original sealed-object prelink gate passes. Complete linked and
loaded text is checked. The maximum stack requirement is **15,568 / 65,536**
bytes (`strstr`: 15,520); the original stack policy is unchanged.

Independent saved replay rechecks all ordinary and protected observations,
compiled incorrect implementations, native objects and stack graphs. It performs
zero subject compilations, loads or calls. Seventeen replay tests pass, including
altered execution totals, booleans substituted for integer fields, changed
results with rebound journal digests, and altered extracted C definitions.

The first attempt was rejected by the compiler for a duplicate SSA name. Run2
passed execution; run3 repeats it with stricter saved-record type and C-source
checks. The earlier attempts retain separate original outputs and are excluded
from the selected counts.

## Reproduction

```sh
python3 -I -S -B tests/test_linux_substring_v1_native.py \
  --core-compiler /absolute/profiles/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/profiles/disjoint \
  --output /absolute/fresh-substring-run
python3 -I -S -B tests/test_linux_substring_v1_native.py \
  --verify-only /absolute/fresh-substring-run/report.json
python3 -I -S -B tests/test_linux_substring_v1_replay.py \
  --report /absolute/fresh-substring-run/report.json
```

The complete retained archive is in
`validation/native-linux-substring-v1-20261228/`. This is an ordinary native
component campaign. Default kernel caller integration and guest execution have
separate qualification requirements; full Linux acceptance remains HOLD.
