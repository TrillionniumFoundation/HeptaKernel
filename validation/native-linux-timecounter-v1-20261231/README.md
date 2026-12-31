# Linux timecounter v1 — first native build checkpoint

This checkpoint publishes the seven frozen native verification source files and the first source, contract-test, planning and HIA-build results. The original 26-file sampled-cycle timecounter source baseline is commit `4ea62c7d7876a94abe929f13b4ab69de5dead108`.

## Completed observations

| Phase | Result | Evidence |
| --- | --- | --- |
| Fresh source staging | 152 files, 1,800,067 bytes | `preparation/source-stage-receipt.json`, `preparation/native-source-overlay-receipt.json` |
| First import and dependency check | PASS; 109 actual source inputs, 1,238,453 bytes; 43 qualified tool files and 7 external tools unchanged | `source-preflight-report.json` |
| New original-C reference contracts | 21 tests PASS, 1.084 seconds | `tests/native-reference-contract.stderr.txt` |
| New ABI, owner and retained-history contracts | 31 tests PASS, 0.313 seconds | `tests/native-adapter-contract.stderr.txt` |
| First HIA build | COMPILED; 45 attempted and completed compiler processes, 15 prelinks, 0 subject calls | `hia-build-report.json` |

The 52 new tests use synthetic fixtures and do not load or execute native subjects. The earlier 22 source tests were not repeated. The compiler output directory is preserved on the original desktop host. The first native acquisition is a separate operation; its final result is not asserted by this build checkpoint.

## Fixed campaign plan

`native-planned-budget.json` records planned counts only: 5,784 HIA calls and 5,015 original-C calls across 15 modules and three exports per module. The groups cover ordinary cases, retained owner histories, fourteen deliberately incorrect variants, allocated protected-page cases and raw NULL/length rejection. These values become observations only when the actual acquisition reports are published.

The HIA interface separates its status word from the complete unsigned 64-bit timestamp. Original C retains its real void init return and unsigned 64-bit read/query returns. Both sides preserve their own serialized owner histories, and the original C callback count and sample are recorded independently. The input is a captured cycle sample supplied by the caller.

## Provenance and retention

`first-source-and-build-process-evidence.json` stores the original durable-process start, terminal-state and complete-stream tool results as raw strings, preserving full-width integer fields. The preparation folder retains the complete source history, independent source review, root source review, staging receipts and the exact first preflight controller. Draft-source statements describe their creation-time state; the observations above record subsequent execution.

Existing qualified compilers were reused unchanged. No C compiler or native subject was executed during the five phases recorded here, and no guest was booted. The subsequent acquisition builds its own fresh pair of original-C libraries. Default runtime 104, the root Makefile and all broader kernel completion gates are unchanged. Whole Linux rewrite acceptance remains **HOLD**.
