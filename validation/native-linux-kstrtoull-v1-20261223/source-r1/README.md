# Linux kstrtoull v1: actual source-control evidence

The single root-started source-control job `1a2a55690c9-d253-16bff` completed with exit code 0. All **14 original controls passed**, with zero failures and zero errors. The original outer stdout/stderr are complete at 329/0 bytes; the original suite stdout/stderr are complete at 74/2,036 bytes.

This is source-interpreter and independent-model evidence. The observed execution census is **0 C/HIA compiler invocations, 0 decoders, 0 gates, 0 native loads or calls, and 0 guest executions**. The read-only collector did not start or repeat a process, model, test or interpreter.

## Frozen component and Linux contract

The source is pinned to gregkh/linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, including the complete selected `lib/kstrtox.c`, `lib/kstrtox.h`, ctype definitions, integer/type and errno headers, and `lib/test-kstrtox.c`. These are 18 exact source-data files. Their retention does not claim execution of the Linux C test suite or a complete preprocessed kernel include closure.

The public HIA export is `native_linux_kstrtoull_v1(captured:readbuf, raw_base:u64, output:mutbuf) -> u64`. It has five flattened ABI words, result code 1, effect mask 14, no imports and one export. The unchanged source contains five functions, 48 blocks and 217 instructions.

The bounded wrapper checks output length exactly 8, captured length 1 through 4,096, the low-32-bit base in 0 through 16, and the first NUL inside the captured view before parsing. Base 1 retains the pinned Linux zero-only behavior. An optional plus, radix fixup and one final newline follow the original value semantics. Overflow stays sticky and takes ERANGE priority over invalid trailing text. Bytes after the first NUL are ignored. Successful publication writes eight little-endian bytes; a normal error preserves both complete roots. The resident, stable and disjoint view preconditions remain explicit.

The frozen ABI's candidate-stage qualification field is retained verbatim. This directory's original reports and qualification record supply the subsequent actual source outcome; no generated source or ABI was rewritten to change its historical stage label.

## Actual source and observation results

| Observation | Actual result |
|---|---:|
| Original methods attempted / passed | 14 / 14 |
| Failures / errors | 0 / 0 |
| Declared source files | 29 |
| Before/after source identities | All 29 equal in both outer and inner reports |
| Fresh host source SHA256, modes and single-link checks | All 29 match |
| Loaded project modules | 5 |
| Suite-phase read paths | 29 |
| Forbidden execution events | 0 |
| Typed interpreter calls / returns | 9,536 / 9,534 |
| Original calls-minus-returns | 2, retained without normalization |
| Corpus observations | 6,351 |
| Literal observations | 288 = 36 literals at eight offsets |
| Property observations | 2,875 |
| Actual text-mutant observations | 23 |
| Parser-refusal observations | 12 |

The suite itself snapshots every declared file, including documentation. Its 29 suite-phase reads are therefore not described as an isolated functional-read closure. Original counters, method output and all observation counts are retained; observation-list counts are not substituted for interpreter call counts.

The fixed publication comparison uses main `68e55768561beff385c221d11e85af73653f0fe0`: 28 component/source-data paths are absent there, while `compatibility/hia-link-disjoint-toolchain-lock.json` remains the exact existing blob `a4b8a2a59ba99c11187cd93c8b0ca402088cd28f`. The complete 29-input map is in [source-publication-map.json](source-publication-map.json).

## Original evidence

- [report.json](report.json) is the original outer report: 31,830 bytes, SHA256 `86a0956850b9cb8fc0c7f2cd11e553190c4ef0846e93302cf8245a6b3086b7ce`, actual Git `05545dc21857b6fbf3eafa10daf75827bad74a32`.
- [suite-report.json](suite-report.json), [stdout.txt](stdout.txt) and [stderr.txt](stderr.txt) retain the original suite report and complete inner streams.
- [source-process-records.json](source-process-records.json) retains the original exact request, root caller/start response, authoritative terminal, complete outer streams, all actual durable files, original report bytes and fresh file-identity responses.
- [inputs.json](inputs.json), [preparation-report.json](preparation-report.json), [preparation-process-records.json](preparation-process-records.json) and [bootstrap-receipt.json](bootstrap-receipt.json) retain the earlier pure preparation.
- [qualification.json](qualification.json) records the collector's ten saved-data consistency checks.
- [source-audit.py](source-audit.py), [prepare.py](prepare.py), [drivers-whole-inverse.json](drivers-whole-inverse.json) and [typed-interpreter-whole-inverse.json](typed-interpreter-whole-inverse.json) retain the reviewed implementation and its complete lineage.

The source request supplied no stdin. Its actual durable directory contains **12 files**, all collected in full, including the two empty lock files. No thirteenth file is invented; the original caller start receipt is preserved separately. Original JSON is retained as raw text, including wide integers.

## Large raw observations retained on the host

All five original JSONL files remain at:

```text
/home/qian-qi/.heptakernel-active-6caa/linux-kstrtoull-v1-source-r1/source-controls-r1/suite
```

| Original file | Rows | Bytes | Original mode |
|---|---:|---:|---:|
| corpus.jsonl | 6,351 | 24,336,844 | 0600 |
| goldens.jsonl | 288 | 781,736 | 0600 |
| properties.jsonl | 2,875 | 9,198,938 | 0600 |
| mutants.jsonl | 23 | 98,075 | 0600 |
| parser-refusals.jsonl | 12 | 2,709 | 0600 |
| **Total** | **9,549** | **34,418,302** | |

[raw-stream-index.json](raw-stream-index.json) gives each complete SHA256, length, mode, immutable-read version and original report-computed Git identity. Fresh host `file_info` reads independently confirmed all complete SHA256/length/mode values. **The JSONL bodies have not been uploaded or packaged by this delivery.** Their report-computed Git identities are not labeled as actual Git creates. A complete raw archive remains pending; no models or interpreter were rerun to reconstruct observations.

Full Linux acceptance and default runtime integration remain unchanged. Compiled-code, linked-text, stack, native observer/replay and guest qualification are outside this source-only result.
