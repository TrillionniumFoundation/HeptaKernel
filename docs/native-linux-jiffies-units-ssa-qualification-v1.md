# Jiffies unit conversion: SSA source qualification

This revision repairs one function-wide SSA-name collision in each supplied-value component. The rational-branch instruction result and its jump operand use `rational_result`; the `publish` block still receives `result_value`. Arithmetic, raw-word normalization, error order, output layout and the fixed compiler are unchanged.

## Actual source qualification

| Component | Original job | Tests | Frozen source files | Functional reads | Project modules | Corpus observations |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `jiffies64_to_units_hz` | `1a2a4e6c4a7-d253-161ad` | 26 passed | 29 | 28 | 5 | 27,122 |
| `jiffies_to_units_hz` | `1a2a4e6d408-d253-161af` | 28 passed | 33 | 32 | 5 | 41,121 |

Both original jobs exited 0, without timeout or cancellation. Each complete outer stream is 343 bytes of stdout and zero bytes of stderr. The inner streams are 42/4,833 bytes for units64 and 42/5,205 bytes for word units. Every input's bytes, SHA-256, Git identity and mode match the frozen manifest before and after execution. The original raw reports retain nanosecond values and JSON integers without reserialization.

The revised authors check instruction results and all block parameters in one namespace per function. Entry signatures and their entry parameters count as one definition. The revised typed parsers enforce the same scope. Each suite includes a regression against the exact historical conflicting source, six collision categories, valid reuse across functions, and entry-parameter handling. Original test semantics remain; the complete source edits and parent restoration are retained.

## Interpreter accounting

The units64 interpreter recorded 28,104 calls and 28,093 returns, with 90,049,856 instructions. Its 11 nonreturns are the original eight deliberate fuel refusals and three nonterminating mutant witnesses.

The word-units interpreter recorded 42,721 calls and 42,706 returns, with 132,492,739 instructions. Its 15 nonreturns are the original twelve deliberate fuel refusals and three nonterminating mutant witnesses.

Each original report identifies seven complete observation lists: corpus, divider, GCD, literal goldens, mutants, parser controls and properties. Their original files remain at the frozen source-job output paths. The large lossless capsule is pending; this publication includes the original reports, full process records, source manifests and complete source differences. It does not claim independent full JSONL readback yet.

## Machine qualification boundary

These were source/model controls only. Compiler, decoder, ordinary-gate, subject-load, native-call and guest counts are all zero. Revised ordinary compilation, native calls and saved replay are pending separate exact requests.

The original f876 CI compile returned 2 with empty stdout and stderr. Its complete first-failure records remain published. The duplicate SSA names are a separate static finding supported by the fixed compiler's namespace rule; no textual compiler diagnostic was observed. A successful new compile is still required to establish machine qualification of this repair.

The shared generic runner, static admission helper, Make targets, workflows, fixed compilers, ABI result codes, loading policy and 65,536-byte stack policy are outside this revision.
