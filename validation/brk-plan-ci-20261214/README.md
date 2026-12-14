# Ordinary heap transaction planner: exact GitHub CI PASS

[Run 49308865654](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49308865654) / [job 151720662918](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49308865654/job/151720662918) completed successfully at source [e7e0c2a0fbca21e73b52b8b4308770d018f88abd](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e7e0c2a0fbca21e73b52b8b4308770d018f88abd). The job ran from 2026-12-14T14:48:12Z to 2026-12-14T14:49:56Z. These are the actual GitHub Actions results for this source, independent of any earlier local execution.

## Actual qualification

| Measurement | Observed result |
| --- | ---: |
| Total native component calls | 5695 |
| Original campaign calls | 5619 |
| Original control witnesses | 38 |
| Original graph calls, campaign plus witnesses | 5657 |
| Compiled normal-return controls | 38 |
| Total plan / finish entry calls | 801 / 4894 |
| Original plan / finish entry calls | 776 / 4881 |
| Original shape refusals | 31 |
| Successful logical state changes | 235 |
| Original graph | 1 object / 2 ABI records / 0 relocations |
| Unchanged native gate capacity | 24 |
| Required standalone stack / capacity | 28624 / 65536 bytes |
| Source inputs / artifacts reread by final recorder | 173 / 595 |

The count is 5619 campaign calls +38 original witnesses +38 compiled controls =5695. The complete seeded campaign categories are retained in the original receipt. Its26 campaign shape cases and additional witness refusals contribute to 31 original shape refusals; they are not 31 extra executions.

Independent replay rechecked all 5695 normal returns,1093488 owned payload bytes and1457920 guard bytes. Two same-allocation groups contributed 22 calls and passed actual state forward across calls. The 235 observed logical state changes concern the private heap-state record. They are not page allocation, unmapping or physical commit observations.

The final recorder rechecked the exact source/tool/object/loaded-text custody, 173 source inputs and 595 artifacts, and an empty git-status stdout. The 38 controls were bounded normal-return source variants. No machine-code patching or deliberate memory fault is used for this campaign.

The job separately reproduced the released Core, kernel, views, subviews and disjoint compilers before its component build and host campaign. Original graph admission and both-export standalone stack analysis passed. The fixed capacity and threefold-plus4096 reserve were unchanged. Standalone stack qualification is not a full runtime stack proof.

## Exact custody

- Complete original job log: **161345 bytes**, SHA256 **00b32826f579cc98e244a096ca7bafc8b55dbd20381db2f5fd715bc220f479ab**.
- Original printed final CI receipt: log line 1651, retained verbatim in `ci-receipt.json` with one terminal newline.
- Host report named by the receipt: **2580242 bytes**, SHA256 **b3bc02244be1af3dbbcd19420cadf59b092e0b3f054c059b4c39e2962f403a80**.
- Native report named by the receipt: **62687 bytes**, SHA256 **410047d74e1b5f4b169c16bcb1ea78cf2ab679c7beab13b9461157e6a742eff7**.
- Original HIA source: **23253 bytes**, SHA256 **009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29**.
- [Artifact 16764318697](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49308865654/artifacts/16764318697): **16280867 bytes**, **sha256:422ffb76175b8e89a3650c0acef3712aed2da6e7cc4805889dc559e606ea97d5**; API expiry 2026-12-21T14:49:47Z.

The uploader log and GitHub artifact API agree on the archive ID, size and digest. This capture did not download or independently hash the complete ZIP. It preserves those reported identities and does not claim an additional archive readback.

The retained receipt is the exact printed JSON payload; its artifact-file whitespace is not inferred. All 55 parseable single-line JSON payloads are retained with original strings, timestamps and line numbers. Other multiline output remains in the complete job log. The 9 named source/document files in `source-bindings.json` were independently fetched and hashed at the exact successful commit. The broader source/artifact checks are the recorded CI checks, not a claim that this capture independently downloaded every generated file.

## Qualification boundary

The component computes a private brk plan and updates its logical state only according to an explicitly supplied backend outcome. That outcome is not a physical commit receipt. Physical ownership, allocation/reclaim, a real Linux brk call, default syscall12 routing and the integrated callback/heap-backend stack remain unqualified.

The receipt records physical_backend_calls=0, linux_brk_calls=0, privileged_host_executions=0 and guest_executions=0. It also records zero deliberate faults, invalid/protected-memory probes and machine-code mutations. physical_commit_qualified, physical_ownership_qualified, syscall_12_qualified and runtime_qualified remain false. Full Linux acceptance remains HOLD.

No earlier local counts are added to this run. Preparing this evidence executed no repository code, added no native/guest calls and moved no refs.
