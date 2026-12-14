# Main 186 terminal/wait component revalidation

The promoted component passed its dedicated job at exact main source `186f95939a37f129497d0369aee9e545f5a87870`, tree `61748268c8621dca66a73f2c6478c27af15bb4ea`.

- [Run 49350309214](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309214)
- [Job 151869477450](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309214/job/151869477450)
- Actual execution: **2026-12-14T17:40:17Z to 2026-12-14T17:42:47Z**, conclusion **success**.

This is a fresh main-source revalidation. It does not replace the original source-2554 evidence, add new coverage, or establish that the other main workflows have completed.

## Observed complete campaign

The job completed **5678 normal owner-entry returns**: 5614 original campaign calls, 32 original witnesses and 32 compiled normal-return controls. The original object accounted for 5646 calls; the controls accounted for 32. All 32 controls returned normally and were rejected by the independent oracle.

Entry counts were publication **1469**, plan **1124**, validation **1670**, consumption **1415**. The campaign retained **64 original shape refusals**, **1924 actual root reuses without host reset**, **741 logical event publications** and **329 logical consumptions**. These describe ordinary ledger transitions, not real child creation or termination.

Complete recorded replay checked **2576640 payload bytes**, **5153280 before-and-after payload bytes** and **2180352 guard bytes** across all 5678 records. Replay added no calls.

The ordinary graph remained **1 object / 4 ABI records / 0 relocations / capacity 24**, with native gate code zero. The original object SHA-256 was `dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb`, whole loaded-text SHA-256 `c1fa0cb97397a9eb9b29bff65b22eeb02527214de5add02ba84ef7f5d153c35e`, and library SHA-256 `515373e09e81e14833b7834ab174e6c1366652a982ee96ebb45f1977a4082003`.

## New checker was actually used

All seven promoted component files, including the original workflow, source, ABI, builder, host test and two documents, were completely re-read and are byte-identical to source `2554a471cef89763a0437f3ebfacc90153100111`.

This run used the new main stack checker: **32792 bytes**, Git blob `e1f11683ef0d0447d31929ecfcceb0a2fc426461`, SHA-256 `9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`. The prior source-2554 run used checker SHA-256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`. The new checker identity in the original emitted receipt matches the full file independently read from main186.

All four standalone stack requirements remain **27232 / 26272 / 28384 / 32752 bytes**, with the unchanged **65536-byte** capacity, factor **3**, and **4096-byte** reserve. The receipt keeps the requirement for a separate complete runtime callback/syscall-stack proof.

## Exact retained evidence

The original job log is **179335 UTF-8 bytes**, SHA-256 `627f91f193fc6d417d40534bd7a4102ac63cfb25ac8a4e14668057856171776d`. Sixty JSON observations were parsed; the 32 normal-return control observations are retained separately. The sole complete CI receipt appears at original line 1812, 2026-12-14T17:42:36.6014066Z. Its exact original JSON payload plus LF is retained in `ci-receipt.json`.

The host report is **366182 bytes**, SHA-256 `79c7c0c6e518618e4d41aca7de659b4a562f5012e18a2cbf57b3f3d5b8dccb4a`; the native report is **62676 bytes**, SHA-256 `563e66c5427847c2633d8c0dceb3d6756c93d681c8014fb2cf143db5298042bc`.

[Artifact 16789766306](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309214/artifacts/16789766306) is **24809276 bytes**, SHA-256 `60626cb5eb07af0385d5661e42e8dcae07b2ad3c50bb66de0b57ed3cb7030274`. The API and original uploader agree. This reviewer did not download or execute ZIP members. Complete producer readback and replay are recorded by the successful CI receipt; the archive input inventory has not been independently extracted for this evidence review.

## Scope remains unchanged

Actual child creation, task termination, wait syscalls, scheduler block/wake, resource reclamation, user copyout, Linux reference calls, privileged execution and guest execution are all **zero**. Deliberate memory faults, invalid-memory probes, protected-memory probes and machine-code mutations are zero. The ordinary campaign does not qualify raw wait4 argument normalization, concurrent ownership or intermediate publication ordering.

`runtime_qualified` and `default_wait4_supported` remain **false**; `full_linux_acceptance` remains **HOLD**. The new main whole-runtime job and the separate 98-object candidate retain their own source identities and completion requirements.

The manifest binds every other retained file by byte length and SHA-256. The evidence commit was fully read back and changes only logs, JSON and Markdown, with no source/test/workflow edits or ref movement.
