# Linux software hweight: source qualification

The original isolated source campaign passed **16 of 16 controls**. This evidence qualifies the supplied-value HIA source and its bounded Python text interpretation. It records zero compiler, decoder, gate, native-library load, native call, or guest execution.

## Actual results

| Evidence | Original result |
| --- | --- |
| Preparation | Job `1a2a61a6d6c-d253-17bd8`, exit 0; complete stdout 365 bytes and stderr 0 bytes |
| Source suite | Job `1a2a61da70c-d253-17c1f`, exit 0; complete outer stdout 328 bytes and stderr 0 bytes |
| Inner suite streams | stdout 49 bytes; stderr 2,389 bytes; all 16 original methods report OK |
| Declared inputs | 32 files; every before/after byte identity and mode matches preparation |
| Loaded project modules | 5 |
| Corpus / literals | 79,700 observations / 96 literal facts |
| Semantic mutants / parser refusals | 24 / 18 |
| Property observations | 2,107 |
| Typed interpreter | 44 parses; 81,906 calls; 81,901 returns; 1,981,056 instructions |

The difference of five calls and returns is retained: four deliberate fuel refusals and one checked-shift refusal. The strict Python-carrier refusals occur before those counters increment. The reports do not silently equate calls and returns.

## Source contract

The four scalar exports implement the pinned Linux software `__sw_hweight8`, `__sw_hweight16`, `__sw_hweight32`, and `__sw_hweight64` meanings. Each accepts one raw u64 word and returns an exact unsigned count. The first three normalize the C unsigned-int input to its low 32 bits and count their selected low 8, 16, or 32 bits; the fourth uses all 64 bits. The existing checked-shift effect remains **8**. Canonical shift constants are below 64.

The frozen source contains four functions, four blocks, and 100 instructions. Its single-object metadata expectation is 1,312 bytes for four records; no object was compiled in this source campaign. The 23 author pins include 14 complete Linux files at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

## Original records and byte preservation

[report.json](report.json) and [suite-report.json](suite-report.json) are the original report bytes. [source-command-records.json](source-command-records.json) preserves the original issued request/start, authoritative terminal state, both complete outer streams, and all **12 actual durable job files**. The exact SOURCE request omitted stdin, so there is no `stdin.bin`. PREP has 13 original durable files, including its complete 612,975-byte stdin.

[inputs.json](inputs.json), [preparation-report.json](preparation-report.json), and [preparation-command-records.json](preparation-command-records.json) bind the actual prepared material. The suite snapshots every declared path, including documentation; 32 is not presented as a pure functional-dependency count. [source-readback-receipts.json](source-readback-receipts.json) retains the complete version-bound original report and small-stream pages. The frozen source documentation and ABI candidate labels remain unchanged; [qualification.json](qualification.json) records this later actual result.

Four complete JSONL files are preserved without parsing and rewriting their integer payloads: [goldens.jsonl](observations/goldens.jsonl), [mutants.jsonl](observations/mutants.jsonl), [parser-refusals.jsonl](observations/parser-refusals.jsonl), and [properties.jsonl](observations/properties.jsonl). Together they contain 441,632 bytes, with actual Git creates and complete text readback. [raw-observation-metadata.json](raw-observation-metadata.json) retains all five original file modes, versions, sizes, and SHA256 values.

The **17,358,635-byte corpus.jsonl remains at its original desktop path and its full transfer is pending**. Its SHA256 is `074adc02dac7910ff674aa4c989d60d717eaea3d247f6d7e23fea8691129f64c`; `c75985b4970df0e8892fcf5aafa5b633d4c0b8d2` is the report's computed Git identity, not a claimed actual Git create. No corpus reconstruction or source rerun occurred. A complete cohort archive is also pending.

One independent reader assertion initially compared the inner report's path-bearing array with the outer path-keyed map. The preserved diagnostic explains the correction: require 32 unique paths and compare every bytes/SHA256/Git/mode field by path. No producer input, report, or test changed. All 23 final independent result checks passed.

The publication basis is commit `106bf0239ad18af55ee2d635be4a77fc08ec3881`: 31 source paths are new, and the existing Disjoint toolchain lock matches exactly. This evidence changes no default-runtime or whole-kernel acceptance status.
