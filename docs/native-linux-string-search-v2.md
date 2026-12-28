# Native HIA Linux string comparison and search

`src/linux_string_search_v2.hepta` adds five ordinary, read-only HIA operations:
`strcmp`, `strncmp`, `strchr`, `strchrnul` and `strrchr`. The closed object has
no imports, relocations or libc dependency. It uses the existing locked Disjoint
compiler, native prelink gate and complete export-stack analysis.

## Interface

Each readbuf consists of an address and byte extent. Every extent must be at
most INT64_MAX; all extents are checked before payload access. Read-only roots
may alias. The caller retains accessible, stable backing throughout the call.
These are ordinary memory operations, not faultable usercopy or MMIO.

| Export after native_linux_ | Arguments | Result |
| --- | --- | --- |
| strcmp_v2 | left readbuf, right readbuf | Exact Linux generic -1, 0 or 1, sign extended in u64 |
| strncmp_v2 | left readbuf, right readbuf, u64 count | Same comparison, limited by the complete count |
| strchr_v2 | root readbuf, u64 character | First matching offset, or UINT64_MAX for NULL |
| strchrnul_v2 | root readbuf, u64 character | First matching offset, otherwise terminating NUL offset |
| strrchr_v2 | root readbuf, u64 character | Last matching offset through first NUL, or UINT64_MAX |

The pinned generic strcmp/strncmp return comparison sign rather than byte
difference. Bytes are unsigned, including 128 through 255. Character conversion
retains the low eight bits of the complete u64 carrier, matching Linux's
conversion through int and char. The terminating NUL is searchable; later bytes
cannot influence the result.

The bounded adapter refusal is -256 (18446744073709551360), distinct from all
valid results. Every required byte is bounds-checked before loading. Comparison
stops at the first difference or matching NUL. First-match search stops at that
match, even if the unused suffix lacks a NUL. Strrchr must encounter the NUL
before returning its retained last match. A required next read outside the view
returns -256 and preserves every byte.

Strncmp keeps the full u64 count. High-bit counts can succeed when an earlier
NUL or difference terminates the operation. Count zero performs no payload
access after extent admission, including for inaccessible or empty views.
The refusal behavior extends the unbounded C interface at ownership boundaries.

## Accepted native qualification

The r2 campaign executes **144,570 ordinary HIA calls**, **143,122 pinned Linux C
oracle calls**, and **1,448 bounded refusals**. Another process executes **845
additional HIA calls**: 798 read-only exact-end guard-page cases, 20 overlapping
read-only cases and 27 inaccessible-pointer shape/empty-operation cases.
The selected production total is **145,415**. Earlier repeated campaigns and
incorrect implementations retain separate counts.

| Entry | Ordinary calls | Body bytes | Required stack bytes |
| --- | ---: | ---: | ---: |
| strcmp | 67,369 | 1,560 | 8,800 |
| strncmp | 68,765 | 1,576 | 8,848 |
| strchr | 2,812 | 1,208 | 7,744 |
| strchrnul | 2,812 | 1,208 | 7,744 |
| strrchr | 2,812 | 1,192 | 7,696 |

Two native compilations produce identical objects with **7,500 text bytes** and
**1,632 ABI bytes**. Sealed objects enter the original prelink gate. Complete
linked and loaded text is compared. Every export retains the unchanged policy
`3 * (body + 8) + 4096 <= 65536`; no compiler, ABI or stack limit is raised.

The corpus covers every 256 by 256 first-byte pair for both comparisons, all
256 search characters with high-bit aliases, repeated matches, missing NULs,
exact boundaries, high-bit counts, eight alignments, 64 KiB prefixes and varied
deterministic inputs. Twenty-seven literal facts check the separate Python
byte-slice oracle. The exact C function bodies are extracted from the locked
`tests/linux_reference/bitmap_replace_locked/lib/string.c`, compiled with
`-fno-builtin` and without loop-to-library substitution. Refused bounded inputs
do not execute the unconstrained C functions.

Each ordinary record retains complete before/after backing allocations,
including guards and alignment bytes. The protected trace retains complete
accessible mapping images. Saved replay reconstructs expected bytes, exact
full-width results, reference observations and protected categories. It binds
54 frozen source inputs, original compiler qualification, all native artifacts
and all five stack graphs. It loads no subject library, compiles no subject and
adds no execution; the existing disassembler is used for ELF analysis.

Fourteen independent saved-evidence controls reject altered counts/types,
missing sources/exports, false observation or scope claims, and journal result,
index or payload changes. Journal controls update the checksum as well, so
semantic replay must detect the changed data. Five separately compiled wrong
implementations are detected by actual native calls: wrong comparison magnitude,
32-bit count truncation, omitted NUL matching, first-match substitution for
strrchr, and acceptance of unterminated equal strings. Their five calls add no
production credit.

The first execution completed all call comparisons but failed final replay
because the C command used the cc symlink while its identity held the resolved
executable path. Its FAIL report and original source are retained. The r2 runner
resolves tool paths before invocation and repeats the complete campaign with
unchanged HIA. Only r2 supplies the accepted production counts above.

## Reproduction

Use qualified compiler paths and fresh output directories:

```sh
python3 -I -S -B tools/author_linux_string_search_v2.py --check
python3 -I -S -B tests/test_linux_string_search_v2_native.py \
  --core-compiler /absolute/profiles/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/profiles/disjoint \
  --output /absolute/new-string-search-run
python3 -I -S -B tests/test_linux_string_search_v2_native.py \
  --verify-only /absolute/new-string-search-run/report.json
python3 -I -S -B tests/test_linux_string_search_v2_replay.py \
  --report /absolute/new-string-search-run/report.json \
  --output /absolute/new-string-search-replay-controls
python3 -I -S -B tests/test_linux_string_search_v2_mutants.py \
  --report /absolute/new-string-search-run/report.json \
  --output /absolute/new-string-search-mutants
```

`tools/linux_string_search_v2.mk` provides native, replay and mutant targets.
`test-linux-string-search-v2-all` sequences production before its dependent
campaigns even with parallel Make. All outputs must be fresh; failed attempts
remain separate. Exact build replay also accepts the selected build report.

The complete evidence is retained in
`validation/native-linux-string-search-v2-20261228/`, including both ordinary
attempts, actual build, both separate incorrect-implementation campaigns,
replay controls, full compiler profiles and all original source snapshots.

This qualifies ordinary native Linux string primitives. Default runtime adoption,
other architectures and whole-kernel behavior retain their separate integration
requirements. Guest execution is zero and full Linux acceptance remains HOLD.
