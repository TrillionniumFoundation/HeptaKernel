# Signed kstrtoll source qualification

The frozen HIA implementation passed its only authorized source suite: **19 controls, 0 failures, 0 errors**. Original job `1a2a58dd57c-d253-170d3` exited 0, with all 329 stdout bytes and zero stderr bytes preserved. The inner test log contains all 19 original method results and reports 40.466 seconds.

This is source-interpreter and independent-integer-model qualification. No compiler, decoder, ordinary gate, native load/call, or guest was executed for this signed component.

## Qualified semantics

The public entry takes a readonly captured byte view, one raw u64 base, and an exact 8-byte mutable output. Its ABI is `[6,1,7]`, five flattened words, result 1 / effects 14 / contract 1. The capture contract requires 1 through 4096 bytes and a first NUL. The base is normalized to low 32 bits, with the explicitly supported range 0 through 16, including the fixed Linux base 1 zero-string behavior.

Signed conversion preserves a single optional sign, negative zero, INT64_MIN, INT64_MAX, one optional final LF, and first-NUL termination. It rejects a second sign. The error order is unsigned overflow, trailing syntax, then signed range; failure preserves both full roots. Success writes all eight little-endian result bytes as the signed 64-bit pattern and returns status 0.

## Actual source evidence

| Item | Actual |
|---|---:|
| Frozen source inputs / actual source reads | 30 / 30 |
| Loaded project modules | 5 |
| Corpus observations | 12,764 |
| Literal observations | 512 = 64 facts × 8 source offsets |
| Property observations | 4,563 |
| Semantic mutants / parser refusals | 33 /12 |
| Typed-interpreter calls /returns | 17,869 /17,867 |
| Typed-interpreter instructions | 16,010,715 |
| Original JSONL rows /bytes | 17,884 /64,036,001 |

The two nonreturning interpreter calls remain in the original counters: the deliberate instruction-fuel refusal and the scan-bound mutant's checked-byte-load refusal. These are intended controls, not omitted observations.

All 30 source files, their 30 output snapshots, and seven inline driver inputs match the frozen bytes and modes. The five loaded module identities agree. The source-read count includes full snapshots and documentation; it is not presented as a pure functional dependency closure. The 12 original SOURCE durable files include no stdin file.

## Original records and readback

`source-report.json` and `controls-report.json` preserve the complete original reports. `source-command-records.json` preserves the exact request, original start/status/complete streams, all 12 durable originals, and complete inner stdout/stderr. PREP originals and the executable review package are mapped separately. Integer-bearing original JSON and JSONL are stored byte-for-byte, not converted through JavaScript numbers.

The actual peer checks all 33 complete semantic-mutant records and all 12 parser-refusal records. The larger corpus/goldens/properties streams remain at their exact desktop paths with complete bytes/SHA/mode/version bindings in `raw-observation-index.json`; their bulk archive is deferred. No saved source suite, VM, or oracle was rerun while collecting evidence.

Three SSH metadata reads were refused by the remote session limit and one Git recursive-tree read lost its transport. Original errors are retained. Explicit same-path metadata reads and exact shallow Git subtrees completed; the original PREP and SOURCE jobs were not rerun.

## Publication boundary

The proposed source change adds 29 paths and retains the existing Disjoint toolchain lock unchanged, against commit `fd2de5a17dd52d78a6b56e20f1e6cd4a964b8082`. The original pinned `docs/native-linux-kstrtoll-v1.md` is preserved as a source input; the separate qualification document and this README record completed results. Root alone publishes main. This source result does not change existing native, syscall, default-path, or whole-system completion gates.
