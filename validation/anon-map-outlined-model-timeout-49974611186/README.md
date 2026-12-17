# Anonymous-map source-model CI: preserved timeout

This directory preserves the original failed run [49974611186](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49974611186), job [154040867313](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49974611186/job/154040867313), at source commit `2a0788642b5008fb6473a0cf147da8b4589dee70`. The original run and job concluded **failure**. The final source-model qualification remains incomplete.

## Observed termination

The unchanged [original CI receipt](original-ci-report.json) records one Python driver start, `TimeoutError`, a 2,400-second timeout, elapsed time 2,400.00195 seconds and child exit code `-9`. The [original child stderr](driver.stderr) is empty. The wrapper terminated the child at its existing time limit.

The [complete child stdout](driver.stdout) contains 43 periodic progress messages. Its last message records 1,075 differential cases, with 1,075 original and 1,075 outlined returns, against a planned inventory of 1,190 cases. That message is a checkpoint. It does not establish the final number of completed cases or calls before termination.

The original [fixture inventory](fixture-inventory.json) contains 1,190 planned ordinary cases, six persistent histories and six planned alias attempts. Those are plan data. There is no original `model/report.json`, so this run has no final differential-model success receipt, final alias-completion receipt or complete end-of-run model readback.

The original error identifies the observed timeout. It supplies neither a HIA counterexample nor qualification of the uncompleted cases. No author, model, compiler or subject was rerun during this preservation review.

## Complete original custody

The [raw job log](job.log) retains all original log output, including all FILE/PART exports. The complete original inner gzip is stored as [evidence.tar.gz.b64](evidence.tar.gz.b64): canonical base64 followed by one LF. Decode that transport to recover the original 5,126,664 bytes unchanged.

| Original object | Bytes | SHA256 |
| --- | ---: | --- |
| Complete job log | 7,123,144 | `bfc32ad5048b87dc181df7be8734b416eb75fcee97b6ebf683b74bf0aaef838a` |
| Inner evidence gzip | 5,126,664 | `ee288949b85274a4845f466958429c9dd1b9e349a3bf923727819f1b3878efff` |
| Original failed CI receipt | 11,966 | `a457415c6e7fed2c1ea1fcfd476d4eab3bccde5fa44d1ccd9539cb4946b188a4` |

The independently decoded gzip passes its CRC and length check. Its USTAR contains **46 regular files**, totaling 11,822,241 member bytes. Every member's complete bytes, SHA256, Git identity and original mode match the [original archive manifest](archive-manifest.json); tar headers, padding and trailer were also checked. The successful-run contract would have 47 files. This failed archive is retained with its actual 46-file inventory.

The complete partial `model/cases.jsonl.gz` is retained inside that original archive. Its 7,424,281 bytes have SHA256 `35ed1fded2c87f8b93f390aed20c54aab337012477e4cf5c81404bc039f0559d`. The preservation review did not decompress or numerically review that unfinished inner trace.

All 21 archived CI source inputs, totaling 552,310 bytes, were independently fetched from the exact run commit and matched byte-for-byte. The 19 model input copies match the same original sources. Original modes, including the ordinary files that were mode0644 when the child was killed, remain recorded in the original archive manifest.

The [official run](official-run.json), [official jobs](official-jobs.json) and [official artifact metadata](official-artifacts.json) are retained as raw JSON. The outer GitHub Actions artifact is ID `17084473318`, 10,290,950 bytes, with official digest `d58f9917e029f42b6b26622e8fa7474badb5899ba1776fe02cd3260521dc65f2`. That digest agrees with the original upload log. The outer ZIP was **not downloaded or independently hashed** in this review; the complete inner evidence archive was decoded and checked.

## Qualification boundary

[custody-review.json](custody-review.json) and [custody-observations.json](custody-observations.json) are new independent preservation records. The original receipt, source snapshots, progress output, partial trace and archive were not rewritten.

The review used only ordinary byte, hash, base64, gzip, tar and JSON operations. It made zero new HIA parser/model, author, compiler, linker, native/provider, library or guest entries and triggered no new CI run. The unchanged generic byte reader is retained as [byte-reader.js.txt](byte-reader.js.txt).

Full source-model completion and independent saved-data qualification remain outstanding. Compiler prerequisites, stack-budget qualification, runtime activation and full Linux acceptance remain **HOLD**.
