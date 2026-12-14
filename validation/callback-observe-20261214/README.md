# Callback observation: completed host component evidence

[Run 49222335324](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49222335324) and [job 151426615113](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49222335324/job/151426615113) completed successfully on source commit [649d8f55982a53638dbb16da04a2f6ed121625e2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/649d8f55982a53638dbb16da04a2f6ed121625e2). The job ran from 2026-12-14T06:26:00Z to 2026-12-14T06:28:18Z. All recorded steps succeeded. The original object build printed COMPILED at 06:27:56.2869193Z, the host printed PASS at 06:28:06.3720061Z, and the complete CI receipt was printed at 06:28:06.5677039Z.

This evidence-only directory records an already completed run. Collecting it did not write or execute any native test, change production code, create a workflow or move a repository ref. The exact text job log is preserved alongside the printed JSON observations and GitHub metadata. The pre-existing host fault observations are counted separately from normal returns.

## Observed inventory

| Category | Actual entries |
| --- | ---: |
| Primary boundary matrix | 1,152 |
| Single-bit scalar cases | 128 |
| Actual returned-root boundary replays | 8 |
| Guarded successful original calls | 1,288 |
| Guarded shape refusals | 19 |
| All guarded original calls | 1,307 |
| Protected malformed-shape normal refusals | 19 |
| Original normal returns | 1,326 |
| Original order-fault observations | 4 |
| All original coordinator entries | 1,330 |
| Compiled semantic / order variants | 32 / 4 |
| Compiled normal-return entries | 36 |
| Compiled order-fault observations | 4 |
| All compiled variant entries | 40 |
| **Total native coordinator entries** | **1,370** |
| **Total normal returns / existing deliberate host fault observations** | **1,362 / 8** |

The fixed inventory is taken from the complete printed CI receipt and its explicit source/run identity. The 1,370 entries must not be described as 1,370 normal-return calls. The 36 compiled source variants produced 40 entries because four order variants also had a separate fault observation. These are results from the pre-existing workflow, not new probes created during evidence collection.

Each guarded original call compared all 520 root bytes and 128 guard bytes. An admitted call preserved the other 480 runtime bytes while publishing the complete eight-byte captured slot. The ordinary graph contained one original object, one ABI record, zero external relocations and the unchanged capacity-24 gate. The built caller text had 3,055 bytes. The recorded standalone required stack was 10,864 bytes against the fixed 65,536-byte allocation. That standalone bound does not prove the actual runtime callback stack.

## Original identities

| Item | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 5660 | `492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287` |
| ABI contract | 2398 | `5038c0aeae0eced90cafd81b15b9ff823a0eb46b70e75febab99248a347713cf` |
| Native report | 52524 | `d29f1c137f4ee38003f84b8162bd1dbed03f16236296a702bcf7b9ef738a0d70` |
| Host report | 655257 | `98d85e0e7c53f2de954ad14065deaa3b26e192436e610f1b7fefc26dcc68c131` |
| Complete decoded job log | 161471 | `0adc8dbcdda624c8c81007c5a81b65730055ae4006d0568a389a9396e64b4fcd` |
| Original GitHub artifact ZIP | 16428687 | `9a281f337a634d892b19abd7aa8223db50499b699d106d63beacd5c7944bb4ef` |

Artifact [16723955171](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49222335324/artifacts/16723955171) is named `native-callback-observe-649d8f55982a53638dbb16da04a2f6ed121625e2` and was not expired when queried. Its recorded expiry is 2026-12-21T06:28:07Z. According to the pinned workflow, it retains all five compiler directories, the original native component, host observation output and CI receipt, including source/tool custody and the existing seed, inventory, roots, traces, replays and control outputs. This collection did not download or extract the ZIP; archive identity here is the GitHub API's recorded size and SHA-256.

`ci-receipt.json` is a formatted transcription of the complete JSON object printed in the log, using the same indentation and key order as the pinned workflow's output. The original native and host reports are identified by their CI-observed hashes above; their full payloads remain in the artifact. `printed-json-observations.json` preserves all 52 complete single-line JSON observations, with timestamps. The complete job log preserves the leading byte-order mark and all other returned text.

## Scope

The observed qualification is a host component result for publishing supplied scalar values into owned roots. Provider calls, privileged host executions and guest executions remain zero. The source does not dereference either supplied scalar. Actual architectural entry, runtime RSP provenance, physical ownership, complete callback stack capacity and user return remain separate, unqualified obligations. The receipt keeps `runtime_qualified: false`, `callback_stack_qualified: false`, `architecture_entry_qualified: false`, `actual_runtime_rsp_provenance_qualified: false`, `user_return_qualified: false`, and `full_linux_acceptance: HOLD`.
