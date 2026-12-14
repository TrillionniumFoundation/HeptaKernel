# Exit-publication host component: observed qualification

The existing workflow at source commit `61f788482f3f7e8d6c77dd99bf93a8756770ff5b` completed successfully on 2026-12-14 UTC. This evidence-only change preserves the already completed run. It neither changes nor executes production source, test code, or workflows.

- [Run 49218256514](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218256514)
- [Job 151413639647](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218256514/job/151413639647)
- [Artifact 16721332739](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218256514/artifacts/16721332739)

The job started at `2026-12-14T05:56:40Z` and completed at `2026-12-14T05:58:31Z`, with all returned steps successful. The original build observation was emitted at `2026-12-14T05:58:14.4016395Z`, the host PASS summary at `2026-12-14T05:58:21.2180942Z`, and the complete CI receipt at `2026-12-14T05:58:21.4239784Z`.

## Observed inventory

| Observation | Count |
| --- | ---: |
| Primary full-width matrix and one-bit cases | 192 |
| Actual-output boundary replays | 8 |
| Successful guarded original calls | 200 |
| Guarded original shape refusals | 19 |
| All guarded original calls | 219 |
| Protected original shape refusals | 19 |
| Original normal returns | 238 |
| Existing original publication-order observation entries | 2 |
| All original component entries | 240 |
| Separately compiled normal-return controls | 22 |
| Separately compiled publication-order observation controls | 3 |
| All compiled variant entries | 25 |
| Total native component entries | 265 |

The emitted receipt distinguishes normal returns from the five existing publication-order observation entries. The total of 265 is an entry count, not a claim of 265 normal returns. Altered controls are separate from the original component's 240 entries. The source performs no provider calls, and the receipt reports `provider_calls=0` and `guest_executions=0`.

Every guarded normal-return call compares the complete 544 root bytes and 128 guard bytes. The existing host campaign retains complete before/after roots, exact case inventory and seed, actual-output replay edges, and its independent saved-trace verification. This evidence commit does not introduce, rerun or extend any observation probes.

## Original component and stack scope

| Native build measurement | Observed value |
| --- | ---: |
| Original native objects | 1 |
| ABI records | 1 |
| External relocations | 0 |
| Ordinary native-gate capacity | 24 |
| Complete original object text | 2,807 bytes |
| Standalone required stack | 10,432 bytes |
| Fixed standalone stack capacity | 65,536 bytes |

The workflow reproduced the pinned compiler stages and the builder retained two identical empty-PATH compilations, exact source and ABI binding, ordinary native admission, original complete text binding and the standalone stack measurement. The component's stack result is not a proof of the live syscall callback stack or complete process-exit path.

## Retained files and artifact identity

`job-151413639647.log` is the unedited job log returned by GitHub. It has **157512 UTF-8 bytes**, SHA-256 **87e57c632a5e6b5ca92f6809b3a410421e68dc9f192e5aca4a9711698d0020b8**, including the original text and control characters. `ci-receipt.json` preserves the complete JSON object printed by the CI receipt step; `host-observation.json` and `build-observation.json` preserve the corresponding printed summaries. `printed-json-observations.json` retains every complete JSON output line with its timestamp. `run.json`, `jobs.json` and `artifacts.json` preserve the retrieved API metadata.

The uploaded artifact is `native-exit-publish-61f788482f3f7e8d6c77dd99bf93a8756770ff5b`, ID **16721332739**, size **15,460,863 bytes**, ZIP SHA-256 **79ae83900eaa7c7f16c1b32264cdc83cd6ba9bf52714a6eeb4a27556b99d3832**. GitHub reports expiration at **2026-12-21T05:58:22Z**. The log records 3,307 uploaded files. The artifact contains the five compiler build directories and the native, host and CI evidence directories. This commit preserves the raw log, emitted summaries and exact artifact identity; it does not claim to contain an extracted or reuploaded copy of the complete ZIP.

| Source or report identity | SHA-256 |
| --- | --- |
| Production HIA source | `7a1e17eec4015544fb00465dda09c5227d4798acbd3151f55d769859623b876a` |
| Component ABI | `478f19f11d7f58839c66dae26e2e47c1c95928b0ea20fc17ae1ea8b7faf71121` |
| Native report in artifact | `2ec9ec78826b56dafd6127e311db98121fe1541fbb45b42274ac3cf59040632e` |
| Host report in artifact | `1ad272ecf5cff8804baddcc3916e3ddb97f578b7f702d6c9546021cd88c89a25` |

`manifest.json` binds the UTF-8 bytes of every retained evidence file in this directory other than the manifest itself. Formatting the extracted JSON objects does not change their fields; the original emitted lines remain in the raw log.

## Acceptance boundary

The actual result is **host component PASS** for the exact original source and the recorded campaign. The following CI fields remain unchanged: `runtime_qualified=false`, `callback_stack_qualified=false`, `complete_cpl3_exit_qualified=false`, `guest_executions=0`, and `full_linux_acceptance=HOLD`. No live-kernel integration, complete CPL3 exit, callback-stack qualification, guest execution or full Linux acceptance is inferred.

The production contract and remaining integration requirements are in [the component documentation](../../docs/native-disk-init-exit-publish.md).
