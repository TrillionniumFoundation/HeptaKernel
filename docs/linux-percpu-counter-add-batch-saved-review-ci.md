# One saved-data review of per-CPU add_batch evidence

This package contains an inactive CI collector and workflow. Its only future child is the fixed Python saved-data reviewer for the original add_batch plan/retry campaign. The child reads the original recorded buffers, traces, receipts and ledger; it does not invoke the original HIA parser, source model, fixture module, compiler, linker, emitted code, provider or guest.

The collector and workflow have been composed and compared as complete source text. They have not been parsed by Python AST or a YAML tool, imported, or executed. The new saved-data result, CI result and output identities remain absent. Root controls the later source review, activation and single run.

## Exact source lineage

| Role | Exact Git blob |
| --- | --- |
| Original fold saved-review collector | 96876ff818ff44bd4609bfad6a007206372e9dc7 |
| Original fold saved-review workflow | 038d31fd61c0624bd09432e78950be412d599fb6 |
| Original collector independent source review | 20e372928358f1406f0f176105038a81ad0ddb60 |
| New inactive collector | 22c4068a19c7ea394a1468992972bdef793c89b1 |
| New inactive workflow | aa8d793d5a424079dd5b4f5da2c025299d483bcb |
| Unbound add_batch saved-data reviewer | a51d1edf7144c5e7c5c0c490091fbe33b2d296a0 |
| Baseline reviewer independent source review | c6b30bea65d7229f1b545e0b49c0502bd20aafe0 |
| Actual-bound saved-data reviewer | 498b463b6ac0078433cf6a4ef70674f722547ae1 |
| Exact original evidence descriptor | 9bc29464e643c91b53fb011e5722148ff3226ada |
| Bound source catalog | 7ff4f919f9eb291e7c06688b7d6a5a5f6bc05abf |
| Independent review of the actual binding | 76f813677d4f688ee05ed974dbd72fa9ecb914b7 |

The source is staged as `tools/check_linux_percpu_counter_add_batch_saved_review_ci.py.in` and declares its eventual active path without `.in`. The workflow is staged as `.github/workflows/linux-percpu-counter-add-batch-saved-review.yml.in`. Activation is outside this package.

Six complete runner substitutions and eight complete workflow substitutions recover every byte of the two original fold files. The relation JSON preserves the complete before/after strings. The unchanged runner definitions are `need`, `identity`, `serialized`, `read`, `safe_path`, `remove_created`, `save`, `inventory`, `export_plan`, and `publish_original_bytes`.

The archive function changes only its schema label. The process function changes only the two invocation-receipt schema labels. Its argument vector, environment, subprocess start, timeout, progress-prefix reads, cleanup and stream receipts are unchanged. The main function changes two exact inventory count predicates, their two messages, and the export-failure schema. The remaining changes bind the add_batch inputs and validate its actual child interface.

## The original evidence is already fixed

The model evidence belongs to run 50021174663, job 154194763929, attempt 1 and source commit 920dfa96c961ca8e824b09c854e153947b3db988. Its exact original model report is 43f1ca895e82129f5e41a34c6a310174484ccaaa; its original CI report is 13366f601dd54e3e7d2800daa9b868a16a950c3d. The complete evidence delivery is 5c0d17649cd33f08692cef654960eef4e4133c7b, with manifest 68a38a77d03c82b696c6701ce21441cda3d6cf0b and root custody review 3ecb694860b69d3041bdb18b7438dbc748a77f1c.

Those original records contain 2,764 ordinary model returns and six separate pre-entry alias refusals: 2,770 saved rows and 5,540 ledger events. There are 23 original model source snapshots, 28 model files, 26 original CI sources and 59 original archive members. The original gzip is 1,383,594 bytes; its outer tar is 5,836,800 bytes and its regular payloads total 5,779,858 bytes.

These are observations from the original model and its completed custody. They do not constitute a result from the new saved-data reviewer. The original byte strings remain unchanged.

The collector reads six exact repository files: raw run, jobs and artifact API replies; the complete original job log; the complete original archive manifest; and the full original gzip represented as base64. The original binary archive and all 59 payloads remain losslessly present in that base64 and the complete logged export. The child checks these bytes against the fixed descriptor and the original full manifest. The collector does not reconstruct original JSON.

## Sources, copies and output membership

| Category | Files in a successful new archive |
| --- | ---: |
| Fixed CI source copies, including the new collector and workflow | 33 |
| Complete original raw evidence copies | 6 |
| New child report and complete checked-record transcript | 2 |
| Original child stdout and stderr | 2 |
| Child invocation-start and invocation-result receipts | 2 |
| New outer CI report | 1 |
| **Total regular members** | **46** |

The 33 CI sources contain the original 26 CI inputs plus the bound reviewer, actual descriptor, bound catalog, separate baseline source review, separate actual-binding review, collector and workflow. Their total is 732,723 bytes. The six raw evidence files total 3,930,839 bytes. All 39 runtime input files therefore total 4,663,562 bytes before new result bytes exist.

The child itself reads 26 original sources, its own source and the six original evidence files: 33 files and 4,540,768 bytes. This child count is distinct from the collector's 33 source copies. The catalog lists all paths and hashes and the exact 46 success member names.

The new physical archive contains the original gzip transport, not a second unreported expansion of the original 59 files. Full original contents are checked by the child; the copied source, original transport and new result files are independently bound by the outer collector. Both levels retain their own manifest and status.

## Single child and strict result interface

The only allowed child command is the running Python executable with `-I -S -B`, followed by the exact bound reviewer path and `--root ROOT --evidence RUN/evidence --output RUN/review`. Its environment is limited to empty `PATH`, `LC_ALL=C` and `PYTHONHASHSEED=0`. Python 3.12, no optimization, isolated mode, disabled site imports and disabled bytecode writes are required.

Before this child is started, the collector verifies both actual independent review files, the exact reviewer and descriptor identities, the fixed original run, the complete source/evidence mapping and all source bytes. The original None-review gate remains in the source and would refuse before output creation if the bound review identity were absent.

A successful child must produce precisely `review/report.json` and `review/checked-records.jsonl`, each at mode 0600. The report must use schema `heptakernel.linux-percpu-counter-add-batch-saved-data-review.v1` and status `SAVED_DATA_NUMERIC_REVIEW_PASS`. It must bind the original model and CI reports, all original sources, all raw evidence, the complete 59-member archive and its exact counts.

The report must record the independent recheck of all 2,770 rows, all 5,540 ledger events, the complete original statistics and raw checked-record transcript. The complete stdout must contain 27 completed-record progress lines, at the original saved-review cadence of 100, and one final summary tied to the complete child report. No expected summary is substituted for a missing output.

The collector requires the ten execution-boundary counters to be integer zero. Live CAS or atomicity, lock/IRQ/migration, actual counter publication, and C target equivalence for wrapped `abs(S64_MIN)` or signed overflow must remain explicitly false. The mathematical add_batch source relation and its retained upper 32 retry rule are checked by the fixed child, never reimplemented in this collector.

## Byte preservation and failure closure

The collector saves every original source and raw evidence file and remembers its initial full identity. After the child, it compares the checkout input, retained raw bytes and saved copy. It also rereads the original child streams and both exact invocation receipts.

The first success inventory has exactly 45 files. Its identities come from the verified inputs, original streams and actual child files. After the parent report is written, the archive must contain exactly those 45 identities plus the raw parent report, producing 46. The archive is decoded and compared with every complete original run file, including mode; it is not accepted merely because two later inventories agree.

The four complete log exports are `evidence.tar.gz`, `archive-manifest.json`, `run/report.json` and `run/review/report.json`. Their FILE/PART prefixes are `HEPTAKERNEL_PERCPU_COUNTER_ADD_BATCH_SAVED_REVIEW_FILE_V1` and `HEPTAKERNEL_PERCPU_COUNTER_ADD_BATCH_SAVED_REVIEW_PART_V1`. A PART carries at most 4,096 base64 characters. The complete aggregate encoded size must pass its original cap before the first export marker.

All final whole-file rereads and final printing stay inside the original protected export closure. An input, child, archive, stdout, log-export or final-read failure cannot leave a newly unverified outer PASS report in place. Partial original streams, receipts, child failures and original archives are retained. A historical child success or pre-export observation alone is not complete CI success; the actual GitHub result and final export remain required.

## Limits and workflow roles

| Existing gate | Unchanged value |
| --- | ---: |
| Child timeout | 2,400 seconds |
| One regular member | 64MiB |
| Total archive payload gate | 128MiB |
| Regular file limit | 96 |
| Aggregate logged base64 characters | 24MiB |
| Workflow job timeout | 45 minutes |

No present estimate is treated as evidence that a future archive will fit. The existing caps run against the actual bytes and retain their original failure behavior.

The workflow remains limited to pushes on `codex/hia-shared-vm-8180` in `TrillionniumFoundation/HeptaKernel`, with exact 39 relevant paths. It retains read-only repository permissions, no credential persistence, a pinned checkout/setup-python/upload-artifact action, non-cancelling concurrency, and exact clean tracked HEAD checks before and after the attempt. The post-attempt source check and artifact upload keep `if: always()`.

The entry loader reads the exact tracked collector bytes, matches their Git object to HEAD, and compiles those same bytes; it does not load a cached project module. This is only source in the inactive workflow today. No workflow or child has been run for this package.

## Qualification boundary

This package supplies reviewed-input plumbing and evidence preservation for one future saved-data recheck. It changes no HIA source, original model, source limits, compiler lock, profile, allowlist or active runtime route.

The original per-CPU producer, live CPU/task/lock/IRQ authority, atomic read/CAS behavior, retry concurrency, protected slow-path update and actual kernel integration remain separate obligations. Wrapped integer behavior in the source model does not close the open C target equivalence questions. Full Linux acceptance remains HOLD.

