# Five Linux time leaf source suites

The new `tools/run_linux_ktime_leaf_checks.py` entry runs the complete original source/model test classes in a private stage selected by component.

| Component | Tests passed | Model vectors | Exact inputs |
|---|---:|---:|---:|
| ktime_order | 19 | 8,475 | 17 |
| ktime_set | 14 | 9,498 | 25 |
| ktime_add_safe | 14 | 12,033 | 24 |
| ktime_delta | 26 | 3,314 | 28 |
| clocksource_delta | 9 | 19,900 | 21 |
| Total | 82 | 53,220 | 80 distinct files |

Every command completed with exit zero and complete durable stdout/stderr. These are source and parsed-HIA model results; the entry performs no HIA compilation, decoder, native gate, subject load/call or guest boot.

## Reproduce

Use one fresh absolute output directory outside the checkout for each command:

```sh
python3 -I -S -B tools/run_linux_ktime_leaf_checks.py --component ktime_delta --output /absolute/fresh/ktime-delta-source
```

Other component names are in the table; `--root` optionally selects an explicit checkout. Each process runs one component. Add-safe mutation fixtures and Python cache probes are confined to its evidence directory.

## Source and observation binding

The fixed source snapshot is `022573e669bf7903cffde2afdc11a3c57410c787`. Runner blob `baf569e575161952e38e735730232a0d6ce7fa91` is 48,088 bytes, SHA-256 `33a12100b4c9c983b85b076f7f28275d7f852488452282e253158a7fe92d3f16`. All 80 paths match that snapshot and were remeasured while staging.

No original test method changed. The runner is derived from scalar entry `5909e51c018a1f309c1bc9360fe1a348aeb1cf88` by 27 explicit substitutions whose full inverse recovers the original complete file. Independent peer review found no blocking issue.

Delta runs both `DeltaSource` and `DeltaModels` and collects their existing observation containers. Its interpreter counters cover the named 3,314-row corpus, not all calls from the 26 tests. Original JSONL buffers are archived byte for byte with full-width Python integers, without JavaScript numeric serialization.

The archive contains prepared sources, all five private stages, full reports and model/JSONL observations, exact command requests and original MCP response text, six original durable job directories, and the packing script. Every archive member is reopened and compared byte for byte and by mode; original files are reread afterward. Packing executes no tests or machine code.

Native build/run/replay results are separate records. This source entry establishes no live clock acquisition, kernel timekeeping, default runtime integration, Linux workload acceptance, or full kernel rewrite completion.
