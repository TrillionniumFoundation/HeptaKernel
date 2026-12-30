# Linux glob_match HIA source qualification

This batch implements the bounded-view HIA adapter `native_linux_glob_match_v1` for the fixed Linux `glob_match` function. It includes the complete original `lib/glob.c`, declaration, KUnit fixture, and ATA consumer source pinned in the [source lock](../compatibility/native-linux-glob-v1-linux-source-lock.json). The upstream revision is [7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/commit/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).

## Implemented contract

The public function accepts two read-only caller-owned byte views and returns match `1`, non-match `0`, or unsigned `2^64 - 256` for invalid view metadata or an unavailable byte required by the original control flow. View lengths are bounded by `INT64_MAX`; the interpreter's per-case execution budget is a fixture limit, not an ABI length ceiling. The adapter preserves the original string-before-pattern read order, branch-dependent class and escape reads, literal `[` fallback for a malformed resident class, unsigned byte ranges, and the most recent star retry checkpoint. It does not prescan both strings for NUL.

The source contains three functions, 49 blocks, 135 assignment operations, 49 terminators, seven static load sites, and no stores. The four physical argument words correspond to the two logical read views. The declared read/trap effect mask is 10; maximum source call depth is two. The typed author verifies complete template binding, CFG edges, view origins, fixed operation effects, and internal call effects. `glob_match_len` and the ATA consumer itself remain outside this implementation batch.

## Actual source qualification

The source-generation check ran as durable job `1a2c50faf52-49c7-1cbf6`: exit 0, complete stdout 428 bytes, empty stderr. Its [complete report](../validation/linux-glob-v1-author-check-r1.json) records four declared templates and 11 structural refusals. The report is 29,149 bytes, SHA-256 `e55e0a8c1aba9d3584901b2cf1565b1da38bc47624970ef69bd0b9a1c3994324`.

The source interpreter ran as durable job `1a2c5108bbb-49c7-1cc18`: exit 0, complete stdout 477 bytes, empty stderr. Its [complete report](../validation/linux-glob-v1-source-evaluation-r1.json) records:

| Case class | Actual source calls |
| --- | ---: |
| Ordinary cases | 723 |
| Required-read boundary cases | 25 |
| Invalid logical shapes | 3 |
| Reuse of the same caller buffers | 4 |
| Deliberately incorrect source variants | 3 |
| Total | 758 |

There were two caller updates, 24,497 virtual loads, zero stores, a maximum of 381,053 interpreted steps in one case, and observed source call depth two. Both read-only roots were preserved. The fixture contains 64 exact original KUnit rows, 639 literal checks, and 724 additional regex comparisons; these counts describe different checks and must not be added to the 758 source calls. Exact byte-read sequences are checked for the boundary fixtures. The complete report is 51,540 bytes, SHA-256 `5db1a7d8c200b9db4930554067ffeeea4840aae058dbed2f40fd43e28f76d990`.

The retained complete source observation journal is 1,116,295 bytes, SHA-256 `79fe485e1b72b42e0097cc739861ea335f612d9d65673eb65d8fc7931c05e055`. The two caller-update records are 615 bytes, SHA-256 `ef5a6ad0108efca333b3a211ca95b9f8e9b669b8d587a555fae63de71119d82d`. These large observations remain in the durable task workspace for a later full evidence bundle; this source commit publishes their identities and the complete result report.

## Review and execution boundary

The [independent source review](../validation/linux-glob-v1-source-peer-review-r1.json) and [root source review](../validation/linux-glob-v1-root-source-review-r1.json) cover all 16 fixed source files, totaling 380,327 bytes. The fixed ATA source is consumer evidence; neither ATA code nor original kernel KUnit tests were executed by this batch.

All reported C compiler, original C function, subject-library, machine-code, and guest calls are zero. Machine stack usage has not been measured. Default runtime adoption remains false and full Linux acceptance remains `HOLD`. Actual compilation, original-C comparison, and native qualification require their own completed stages and reports.
