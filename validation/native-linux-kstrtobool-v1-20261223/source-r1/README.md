# Linux kstrtobool supplied-byte source qualification

The one root-started SOURCE16 job `1a2a5754f36-d253-16e87` completed with authoritative exit 0. All 16 original controls passed. The complete outer streams are 328/0 bytes; the original inner streams are 75/2,109 bytes. `report.json` and `original-suite-report.json` are unchanged original JSON, including their original integer text.

## Exact scope

This standalone HIA source follows `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `lib/kstrtox.c:kstrtobool`. It classifies a captured read-only byte view into an exact one-byte mutable output. The fixed Linux true prefixes include e/E, y/Y, t/T and 1; false prefixes include d/D, n/N, f/F and 0. o/O requires a present second byte, with n/N selecting true and f/F false. Suffix bytes are ignored. Output-shape admission occurs before input loads, and failures preserve both complete roots.

The source ABI has one export, parameter codes [6,7], four flattened words, u64 status result and effect mask 14. The predicted 352-byte object metadata is a source contract; no compiler or gate was invoked here.

## Actual evidence

The original controls produced 66,052 corpus observations, 55 literal vectors at eight offsets (440 observations), 6,610 property observations, 24 semantic-mutant observations, 18 parser refusals and 28 Python-carrier/observer/pin refusals. All 19 declared source files and modes matched before and after execution, their original snapshots, the prepared manifest and fresh file metadata; five project modules loaded. The suite itself snapshots all 19 declared files, including documentation, so its read set is not labelled a pure functional dependency closure.

The original VM counters remain 73,152 calls and 73,148 returns. `counter-attribution.json` binds the three recorded checked-byte-load mutant exceptions and the recorded positive-fuel refusal to the complete original source blocks. The counters were not normalized or repaired.

`source-command-records.json` preserves the original issued request and MCP start, authoritative terminal, both full EOF streams, all 12 actual durable files, reports, metadata and raw retrieval responses. SOURCE supplied no stdin; the earlier PREP job had its own 13-file durable set. `source-readback.json` records 19 completed read-only checks.

## Raw observations and pending archive

All six original JSONL files remain at their host paths in `raw-observations-index.json`: 73,172 rows and 124,055,805 bytes in total. The three small streams are included in full as `original-mutants.jsonl`, `original-parser-refusals.jsonl` and `original-python-observer-pin-refusals.jsonl` (98,086 bytes). Their actual Git create receipts and full readbacks are retained.

The corpus, goldens and properties bodies total 123,957,719 bytes and remain pending complete capsule transport. Their full SHA256, POSIX mode, immutable-read version and original report-derived row/Git identities were checked; those computed body identities are not represented as successful Git creates.

Collection performed no source, model, VM or test rerun and launched no process. There was no compiler, decoder, gate, native load/call or guest execution. The original source-only success does not change global syscall/family/gate statuses or either full-rewrite/inventory completion flag.
