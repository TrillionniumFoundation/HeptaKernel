# Linux time64_to_tm: first HIA source qualification

## Result and scope

The fixed **31-file / 228,222-byte** source set passed its first executed source
gate. The HIA has **9 functions, 38 blocks, one export and four physical argument
words**. Both new suites passed: **12 exact-source/file tests** and **19
calendar-model/typed-source-VM tests**. The VM completed **124 observations,
553,673 interpreted instructions and 2,740 byte stores**.

Native HIA/C compilation and execution counts for this checkpoint are **zero**.
Whole-Linux acceptance remains **HOLD**. The inherited default runtime is 104;
the three later external runtime107 commits remain intact.

The interface is
`native_linux_time64_to_tm_v1(result:mutbuf, raw_seconds:u64, raw_offset:u64) -> u64`.
It retains signed64 seconds, signed low32 offset and full-width tm_year.
It writes the eight real LP64 struct tm fields, preserves four padding bytes
and bytes outside fields, and rejects invalid output extents before writes.
The result status is separate from the date fields. The original bridge is
genuinely `void oracle_time64_to_tm(time64_t, int, struct tm *)`.
Actual C padding behavior awaits the selected compiled profile's observation.

## Original source

Upstream: `gregkh/linux` at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

All **18 complete original files / 50,184 bytes**, **21 exact regions / 4,365
bytes**, the complete **2,892-byte** function and **1,238-byte** LGPL notice are
retained. Root independently fetched the immutable commit-pinned whole files,
checked exact byte/line/translation-unit bindings and reconstructed the entire
**8,094-byte** original-C unit.

See [root-original-provenance.json](root-original-provenance.json),
[arithmetic bounds](../../docs/native-linux-timeconv-v1-source-arithmetic.md)
and [component contract](../../docs/native-linux-timeconv-v1.md).

## First executed gates

| Gate | Durable job | Result |
| --- | --- | --- |
| Create-only source materialization | `1a2cab6de1b-13a23-1f13` | PASS; 31 files and actual 0644 modes |
| Author / CFG / type structure | `1a2cab79ceb-13a23-1f25` | SOURCE_PASS |
| Original source / region check | `1a2cab790b6-13a23-1f1f` | SOURCE_PASS |
| Provenance / file corruption controls | `1a2cab7e181-13a23-1f2b` | 12 tests PASS; 0.059 s |
| Model / typed source VM | `1a2cab7e959-13a23-1f2c` | 19 tests PASS; 6.998 s |
| Final source / report byte freeze | `1a2cab96ba5-13a23-1f64` | PASS; 31 sources and four reports |

The source commands used isolated Python with `-I -S -B`:

```sh
python3 -I -S -B tools/author_linux_timeconv_v1.py --check --report FRESH/author.json
python3 -I -S -B tests/linux_timeconv_v1_reference.py --report FRESH/reference-source.json
python3 -I -S -B tests/test_linux_timeconv_v1_reference.py --report FRESH/reference-tests.json
python3 -I -S -B tests/test_linux_timeconv_v1_cases.py --report FRESH/model-source-tests.json
```

`FRESH` is a new output location. The executed campaign is
`/home/qian-qi/heptakernel-0095-work/timeconv-v1-source-r1`.
[operator-receipts.json](operator-receipts.json) retains full argv, raw durable
start/status and complete stdout/stderr. Raw tool JSON strings preserve runtime
fingerprints without narrowing their integer values.

Tests include every day of a 146,097-day Gregorian cycle, independent
January-based ordinal checks, signed64 extremes, offset high32 aliases, eight
alignment phases, exact 40-byte acceptance, atomic refusal, padding, retained
owner continuity, bounded VM execution and 11 returning wrong-source witnesses.
VM guard/NULL labels are specifications; actual guard pages require the future
protected native child.

## Complete evidence

- [Fixed manifest](source-preparation-manifest.json)
- [Complete source and earlier unexecuted correction history](source-and-history.json)
- [Final independent review](independent-final-source-review.json)
- [Independent 31-file byte proof](independent-complete31-byte-proof.json)
- [Root 31-file byte proof](root-complete31-byte-proof.json)
- [Materializer](materialize.py) and [actual materialization report](materialization-report.json)
- [Author report](source-gate/author.json) and [original-source report](source-gate/reference-source.json)
- [12-test report](source-gate/reference-tests.json) and [19-test report](source-gate/model-source-tests.json)
- [Freeze controller](freeze-source.py) and [actual final freeze](source-gate/post-source-freeze.json)

The old lock containing two literal backslash-n separators is retained inside
the history bundle. It was corrected before any checker, compiler or target
execution. The historical preparation manifest predates the final review;
the final review and actual reports record the later state without rewriting it.

## Native work remaining

The native driver, adapter, original-C builder and manual-only workflow are
being prepared separately. The static catalog checked by the source tests
plans **10,957 HIA observations / 10,870 admitted original-C calls**, including
11 independent wrong variants and one protected child. These are planned
counts. Native compiler/ELF qualification, actual memory owners and guard pages,
original-C parity and saved replay remain to be executed from reviewed sources.
