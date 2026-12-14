# Observed NONBLOCK input preparation

The independent input-preparation workflow completed successfully in [run 49236345532](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236345532), [job 151472029308](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236345532/job/151472029308), at source [91528cc6e9475bdde6d987ec01cfcd3b2405763e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/91528cc6e9475bdde6d987ec01cfcd3b2405763e). The job ran from **2026-12-14T08:34:43Z to 2026-12-14T08:35:36Z**. Every recorded step concluded success.

The exact final receipt, printed at **2026-12-14T08:35:28.9524465Z**, has status **PREPARED**. It records **zero native owner calls, zero privileged host executions and zero guest executions**, with runtime_qualified = false. The 4 boots and 146 syscall returns are **planned**, not executed results. Full Linux acceptance remains **HOLD**.

## Prepared program identities

| Variant | Prepared code bytes | Planned syscall calls per boot | User ELF SHA-256 |
| --- | ---: | ---: | --- |
| a | 3,280 | 36 | 19865903b4b4409be0852100e0cef6cad9f36d095bf638f9b47ef0ac7aacc8d9 |
| b | 3,344 | 37 | 133bb6fb6a60ee841ee403da2b0bfa9fcee16d05f2f530cfec4af81f30eedf16 |

The retained plan applies each workload to PC and Q35, giving four planned boots and 146 planned syscall returns. The successful preparation uses assembler output and independent pure models to check program geometry, modeled returns, file/flag lifetime and final zero sidecars. It does not run these programs in a guest or call the HIA NONBLOCK owner.

The preparation report contains **95,501 bytes**, SHA-256 **f09f65b20259e47e566d97e3b62075e0150dd67e7d83bfa6939d02c16e0599f4**. The [pinned workflow](https://github.com/TrillionniumFoundation/HeptaKernel/blob/91528cc6e9475bdde6d987ec01cfcd3b2405763e/.github/workflows/native-hia-nonblock-prepare.yml) required report status PASS, both model results (A:36 and B:37), complete source/tool/input reread, preparation_is_not_native_or_guest_qualification = true, and zero owner/privileged/guest counts before emitting PREPARED.

These observations do not qualify the ordinary native owner host campaign, the 96-object runtime, its syscall stack, physical mappings or any real syscall return. In particular, preparation cannot replace a separate native-host or guest failure.

## Artifact and raw log

The [uploaded artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236345532/artifacts/16730717343) is **native-nonblock-prepared-91528cc6e9475bdde6d987ec01cfcd3b2405763e**, ID **16730717343**, with **1,160,588 ZIP bytes**, SHA-256 **0616b80b5c271579a47cf96f6c4a41a831dec2a7d688ac4ac4e06953316ccafc**, and API expiry **2026-12-21T08:35:29Z**. The upload log and the artifact API report the same identity. The workflow retains the prepared programs, complete pure-model observations, original runtime-support/test source, workflow, documentation and preparation CI receipt.

The exact completed [job log](job-151472029308.log), including its leading BOM, contains **69,889 UTF-8 bytes**, SHA-256 **e37322c2205183658da329f93f4f024f42560374136cb57e6bf2fad7286e1030**. The two complete timestamped JSON records are retained in printed-json-observations.json; ci-receipt.json is the final log transcription, not a separately downloaded artifact report.

run.json, jobs.json, artifacts.json and source-commit.json retain the GitHub API responses. manifest.json records UTF-8 byte lengths and SHA-256 values for this evidence and the updated observed-preparation documentation. The collector did not download or extract the ZIP.

This evidence commit changes logs, JSON and Markdown only. It runs no new native test and changes no source, test, compiler lock, workflow or ref. A successful preparation job is kept distinct from native host qualification and actual guest qualification.
