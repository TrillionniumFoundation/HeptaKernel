# Bound saved-data review for the per-CPU counter fold

This is a source-only binding of the previously reviewed saved-data reader to
the original successful fold model CI run. The bound reader has not been
AST-parsed or executed during this preparation. No new independent numeric
review result, compiler qualification, runtime activation or live per-CPU
authority is claimed.

## Frozen source change

The original template
`tools/review_linux_percpu_counter_fold_saved.py.in` remains byte-for-byte
unchanged at Git blob
`6b79c345ba573f11ceb37767ae4edf1724fc34e6` (72,840 bytes). The new file
`tools/review_linux_percpu_counter_fold_saved.py` is
`0bfbf9b7ae634a70b220b58e16ea21eb980275cb` (92,717 bytes; SHA-256
`e5b46b46f8543b689a741ada9cd7425f36154ea63410ee8afff3e35871f9e1e1`).

The only differences are the module-level scope description and replacement
of `ACTUAL_PINS = None` with one closed JSON literal. All 37 complete
top-level function definitions are unchanged. The full before/after strings
in `validation/linux-percpu-counter-fold-saved-review-bound-8180/source-relation.json`
reverse to every byte of the original template. No Python AST, language
validator or HIA execution was used for that text comparison.

The original independent source review is
`c7b0b631ba5cc0b9a4f3ffc25afd4effed370c1c` at
`validation/linux-percpu-counter-fold-saved-review-8180/independent-source-review.json`.
It covers the original template; an independent review of this new binding
is a separate result.

## Original evidence being bound

The official original run is
[50008073814](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50008073814),
job `154150440182`, attempt 1, on commit
`b6a30b24854a1d8fb31a109e1782fc4e63a3859f`.
The preserved official run and job responses report completion and success,
with all ten job steps successful.

| Original item | Git blob |
| --- | --- |
| Model report, 19,387 bytes | `039b445859a431db195339d562e792f76481aae0` |
| Parent CI report, 34,360 bytes | `18b077a3ae43a0caf614febe96ffbb5c7519df44` |
| Inner gzip, 1,081,552 bytes | `f3a0a6aa16c009216a3feecc060ff7ae6451e59b` |
| Complete gzip base64 plus LF, 1,442,073 bytes | `0d20e6ba0cf797f7673274015fa09495fccd9672` |
| Original archive manifest | `d310a686cf2d05994723f58c1d66e8a7842c5f58` |
| Complete original job log | `4f9995d37c6069ce82f078c4f99ead37e8b7ca71` |
| Root custody review | `05ce3384baaa17dce4072012bc9a610a4b13f206` |

The root custody review and the 17-entry original delivery are preserved
under
`validation/linux-percpu-counter-fold-source-model-ci-50008073814/`.
The original ready is
`bfb54d0b9659b1bf358cea10de42674242822892`; its manifest is
`579fbd5995136d080bf07a56f1115425715c4b5e`.

The archive has 63 regular members containing 4,259,363 payload bytes, all
with original mode 0600. Its 28 CI source inputs total 625,936 bytes; its
25 original model inputs total 574,672 bytes. The model directory contains
30 original files including its report. This preparation independently
decoded the outer gzip, checked its CRC and size, and hashed every member
against the unchanged manifest. The separate original reports and all
duplicated source payloads match byte-for-byte. The inner case trace was
not decompressed or numerically replayed.

The historical original model recorded 1,793 source entries and returns,
plus three caller-contract alias refusals before any HIA entry: 1,796
attempts and 3,592 ledger events. Its report records 1,723 successful shapes
and 70 shape refusals, 1,231,323 model steps, maximum 715 steps and depth 2.
These are original reported observations. The bound reader must later
independently derive and compare every saved row, integer result, access
schedule, counter and ledger byte before it can issue its own result.

The complete original raw trace identity is 7,986,449 bytes with SHA-256
`f7ca52a2368f34664f49dcda79e5169ec1c64c68dc13bb3c37d31f2c9784cca0`.
The new descriptor preserves the full original saved-statistics projection;
it is an explicitly derived binding document, not a replacement original
report.

## Exact input layout

The closed descriptor is
`compatibility/linux-percpu-counter-fold-saved-review-actual-pins-50008073814.json`,
Git `9b3792ac5a8f7635ac632fe04b654e713d4b6f6d`. It fixes all 63 member
identities and modes, the run/job/commit/workflow, six raw evidence files,
the original case count, raw trace identity and complete saved statistics.

The original checkout source table remains exactly 28 files. Including
the bound reader and the six raw evidence inputs, a future invocation
reads 35 fixed files totaling 3,821,228 bytes before the decoded archive
payloads. The complete path mapping is in
`compatibility/linux-percpu-counter-fold-saved-review-bound-inputs.json`.

| Relative name in the future evidence directory | Original repository file under the evidence prefix |
| --- | --- |
| `api-run.json` | `official-run.json` |
| `api-jobs.json` | `official-jobs.json` |
| `api-artifacts.json` | `official-artifacts.json` |
| `job.log` | `job.log` |
| `archive-manifest.json` | `archive-manifest.json` |
| `evidence.tar.gz.b64` | `evidence.tar.gz.b64` |

Each mapping is an exact byte copy. No JSON reserialization, newline
conversion or removal of a log BOM is allowed. API and log originals are
kept in their original repository paths. The outer Actions ZIP is only
identified by the preserved official metadata; this binding does not
claim to have downloaded or independently hashed that ZIP.

## Unchanged execution boundary

The potential future command retains the original interface:

```text
python3 -I -S -B tools/review_linux_percpu_counter_fold_saved.py --root EXACT_CHECKOUT --evidence FRESH_VERBATIM_EVIDENCE_DIRECTORY --output FRESH_REVIEW_OUTPUT_DIRECTORY
```

No command was run as part of this delivery, and no workflow was added or
activated. Existing source/evidence roots must be complete and immutable;
the output must be fresh. The reader checks the bound actual descriptor,
official successful job, all raw exports, exact archive members, frozen
source copies and original reports before creating output or enumerating
the fixed pure arithmetic recipe.

All numeric and file limits remain unchanged: 3,000 ordinary cases,
64 MiB raw trace, 65,536-byte lines, 128 MiB individual evidence files,
160 MiB uncompressed tar and exactly 63 archive members. The new 92,717-byte
reader remains below its unchanged 131,072-byte source-read limit. The
original write/readback, final-print and BaseException cleanup logic is
preserved, including removal of an unverified PASS receipt.

A future successful invocation writes only `checked-records.jsonl` and
`report.json`, with the existing
`heptakernel.linux-percpu-counter-fold-saved-data-review.v1` schema and
`SAVED_DATA_NUMERIC_REVIEW_PASS` status. Their actual identities and sizes
are unknown and remain null in this delivery.

No original driver or source model is imported or called. No compiler,
linker, native library, provider, target entry or guest is involved. The
original low-32-bit signed local conversion, full-width modulo addition,
13/713/715 receipt relations, three alias cases and complete guarded
24-byte-input/16-byte-output checks are unchanged. They remain a finite
saved-transcript review, with no live CPU, lock, atomicity, per-CPU
publication or full Linux acceptance claim.
