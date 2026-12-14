# Ordinary raw wait4 planner: observed GitHub CI

This directory retains the completed GitHub Actions result for source commit `8950d002ae8405a2a8462664c8f505ad62f86fe5` (tree `1170a6fcfebce824bd28af3c0395816b09b68b22`). [Run 49365426774](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49365426774), [job 151923672572](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49365426774/job/151923672572), completed successfully on 2026-12-14, 19:04:51–19:07:13 UTC. This is a fresh CI observation; earlier local results and the earlier source-control compilation failure retain their own source identities.

## Observed result and accounting

The original CI receipt reports **2,097 ordinary native entry calls**. These are 2,019 entries through the original linked graph, 32 compiled HIA source-control entries, and 46 bounded controlled-provider wrapper entries. Within the original graph, 1,507 calls enter the raw wait4 wrapper and 512 enter the unchanged auxiliary owner directly (128 publish and 384 consume). The raw wrapper total across all three categories is 1,585. The 32 original source-control witnesses are already included in the original-graph count.

The controlled C provider recorded 32 actual imports and 14 wrapper refusals before an import. Its 46 configuration calls are recorded separately. The receipt also reports 906 admitted original wait-plan calls inferred from the sealed original graph; these are explicitly **not** C import-observer counts.

The run reused 1,952 actual allocated roots and reread all 2,097 attempt and result records. It compared 2,376,454 payload bytes plus 1,610,496 guard bytes, totaling 3,986,950 guarded bytes. Replay is a readback of saved bytes, addresses and observations; it added zero native calls. No host-side normalization of subject arguments or Python status projection was credited.

The unchanged two-object ordinary graph passed the strict capacity-24 gate with six ABI records and one relocation. The full original four-export owner text and the caller text were bound in the linked library. All five complete export graphs were analyzed. The raw caller requires 30,064 standalone bytes; the maximum export requires 32,752 bytes under the unchanged 65,536-byte bound, threefold multiplier and 4,096-byte reserve. This is a standalone proof, not the default syscall stack proof.

## Fixed Linux comparison scope

The runner reread all 36 members and 33 original artifacts of the pinned historical Linux reference. It used 128 PC/Q35 cases for 384 actual new HIA plan comparisons and 896 HIA history entries. Historical 128 fork and 384 wait4 calls were not rerun or added to this CI's native count; 192 host wait4 observations remain excluded from the pinned-board comparison. The receipt records **zero new Linux executions, Linux syscalls or guest boots**.

## Qualification limits

This PASS qualifies the ordinary raw-to-canonical request and plan path on the retained buffers and cases. The receipt keeps `default_wait4_qualified=false`, `runtime_qualified=false`, scheduler/block-wakeup qualification false, and full Linux acceptance **HOLD**. Actual wait syscalls, task terminations, user copyouts, privileged executions, guest executions, deliberate faults, invalid-pointer/protected-memory probes and modified-machine-code executions are all zero.

The CI host report is 1,152,812 bytes, SHA-256 `593a928bc99fb1706f4a86ff93540c879a0351ddea33dd37826bbd714bc4e981`. Its complete inventory, buffers, traces, controls and replay products are inside the uploaded artifact. The reviewer did not execute a repository program or archive member.

## Retained evidence

The exact decoded original job log is 193,389 UTF-8 bytes, SHA-256 `4c9046af84f918021c59a28e1bbe90b14272126d7a60e2d1fdc41d86e658baab`. All 17 single-line JSON observations are retained, including the exact final receipt text. Unsafe JSON integer tokens are represented as decimal strings only in the convenience parsed observations; the original JSON text and log are unchanged.

GitHub reports artifact **16797573146**, `native-task-wait4-plan-8950d002ae8405a2a8462664c8f505ad62f86fe5`, 22,361,549 bytes, ZIP SHA-256 `a22f1aac8af72b7fe79419a5075b5b6eef666fbf3c6bcad8b672002ffc8c8f69`. This directory retains the exact API identity. The reviewer did not download or independently hash the ZIP; that distinction is explicit in `artifacts.json`.

Eight component source/ABI/builder/host/observer/document/workflow files were fetched independently at the exact commit and hashed. The HIA and ABI hashes match the actual CI receipt. The full runner inventory is preserved in the artifact and named reports rather than represented as independently downloaded here. `manifest.json` binds every other file in this directory.
