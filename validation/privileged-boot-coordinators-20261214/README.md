# Observed host qualification of three boot coordinators

The three existing component builders and controlled-terminal host campaigns passed in [run 49227111353](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49227111353), [job 151442046084](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49227111353/job/151442046084), at source commit [2e51f4a1c699e0c3267d9811a3dcd5e058f7072c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2e51f4a1c699e0c3267d9811a3dcd5e058f7072c). The job ran from 2026-12-14T07:14:28Z to 2026-12-14T07:17:40Z; every recorded step concluded success. Its final CI receipt was printed at 2026-12-14T07:17:26.6597098Z.

This is observed component and host evidence. It does not qualify the original privileged terminal bodies for execution, an ordinary mixed-profile native prelink gate, a runtime boot or fault stack, or a guest transition. Full Linux acceptance remains **HOLD**.

## Actual observations

| Component | Original coordinator calls | Compiled normal-return controls | Derived total coordinator entries | Build / host return codes |
| --- | ---: | ---: | ---: | --- |
| activation-start | 932 | 34 | 966 | 0 / 0 |
| paging-activate | 1,116 | 38 | 1,154 | 0 / 0 |
| stop-start | 3,418 | 41 | 3,459 | 0 / 0 |

The total-entry column is arithmetic derived from the two printed counters. These counts describe this execution only. The individual component counts remain separate; rerunning an existing campaign does not add distinct coverage. The workflow used three concurrent component workers with separate component and host output directories.

Each printed component row reports status PASS, actual_privileged_terminal_calls = 0 and guest_executions = 0. Before emitting PASS, the [pinned workflow](https://github.com/TrillionniumFoundation/HeptaKernel/blob/2e51f4a1c699e0c3267d9811a3dcd5e058f7072c/.github/workflows/native-hia-privileged-coordinators.yml) required the complete host report to have runtime_qualified = false and ordinary_native_prelink = false. Original terminal objects belong to the component's static custody checks; host execution uses the already-authored controlled C imports. This evidence collection wrote no native source, ran no native test and changed no compiler lock.

The existing documentation describes the independent root/event models, retained case inventories, normal-return controls and complete replay checks for each campaign:

- [Activation coordination](../../docs/native-disk-init-activation-start.md).
- [Paging activation](../../docs/native-disk-init-paging-activate.md).
- [Stop-report coordination](../../docs/native-disk-init-stop-start.md).

## Released compiler reproduction

The boot-call compiler step printed PASS with released = true at 2026-12-14T07:17:17.4898175Z. Its compiler SHA-256 was 312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d, and its qualification SHA-256 was 3569729cc20dec8cd71d75824832bca8d26a1b162efdd6299560385754e19db1. The final receipt records released boot-call lock SHA-256 107a106d9f117b52875fde8e2aa8920f1622d4d70ebe044e247b4c8750753c81. The workflow's final unchanged-lock check passed.

## Host report identities

The workflow reread each complete host report and printed its SHA-256:

| Component | Host report SHA-256 |
| --- | --- |
| activation-start | daed552307ead2b5b42b4c6f389b00336a0657b09e495cbc0af91a4f12c4e0d6 |
| paging-activate | e213692f1218c097732e2804c7b7b2027a32fffda37bffb1b8883f100bbf3410 |
| stop-start | 4f4b453caa819214f870a97d9ad1d770dc7b4254bfd83b1dc5f164f3d3005243 |

The successful component build and host command output was redirected into retained artifact files. Those complete host reports and nested custody records were not independently extracted during this evidence collection. Consequently, this directory does not invent unprinted object or library hashes, stack measurements, import-call counts, or additional host-report fields. The summary counters above are the actual values printed by the successful pinned workflow.

## Retained identities and files

The [original job log](job-151442046084.log) is retained exactly as returned by the GitHub log API, including its initial BOM. Its UTF-8 encoding contains **175,383 bytes**, with SHA-256 **ac27fd76ed15b636dabfa7b6bb430f66384dd22314617bcb855251268f8b4db3**.

The [uploaded artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49227111353/artifacts/16724959532) has:

- Artifact ID: **16724959532**.
- Name: native-hia-privileged-coordinators-2e51f4a1c699e0c3267d9811a3dcd5e058f7072c.
- ZIP size: **37,579,223 bytes**.
- ZIP SHA-256: **26c4db39ccdd71e6382ab846db1a44387d5dbfe60799fae66f4413215ce790b7**.
- API expiry: **2026-12-21T07:17:27Z**.

Its workflow paths retain all three complete component and host directories, their redirected logs and summary receipts, and all referenced compiler output directories. The ZIP size and digest are independently present in the job upload log and the artifact metadata. This is an Actions artifact identity, not a claim that this evidence collector downloaded or rehashed the ZIP.

ci-receipt.json preserves the complete final one-line CI JSON object from the log. component-observations.json preserves the three timestamped component rows and explicitly labels the derived entry totals. compiler-pass-observation.json preserves the released compiler PASS row. printed-json-observations.json preserves all complete single-line JSON objects extracted from the original log. They are log transcriptions, not independently downloaded artifact files.

run.json, jobs.json and artifacts.json retain the API responses. manifest.json binds these retained files and the updated component documentation by UTF-8 byte length and SHA-256. The manifest excludes its own digest to avoid a recursive identity.

No production source, test, build support, workflow, frozen compiler lock or Git ref is changed by this evidence commit. Actual original privileged terminal executions and guest executions remain **zero**; runtime qualification and whole-Linux acceptance remain pending.
