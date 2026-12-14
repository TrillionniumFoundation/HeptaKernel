# Main common-entry and linked-I/O campaign: observed PASS

[Run 49293925210](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49293925210) and [job 151668218420](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49293925210/job/151668218420) completed successfully at exact source `84d9f2833b1a9f72898c668914f0ad47a4a13c52`. The job ran from **13:23:39 to 13:25:09 UTC on 2026-12-14**.

The job reproduced the existing compiler locks, bound the retained Linux reference build, and completed the unchanged common-entry and linked-I/O guest campaign. The production test, existing Linux-reference verifier and Make target are byte-for-byte identical to those at the earlier failed source `c140549d67563f9f00ffb7536a78ffb908d525be`; the three independently checked blob identities are retained in `source-bindings.json`. This comparison is limited to those listed files and is not presented as a complete archive input-closure audit.

## Actual campaign inventory

The exact printed summary is retained in `ci-summary.json`:

| Observation | Count |
| --- | ---: |
| Combo guest runs | 6 |
| Positive raw captures | 142 |
| Positive native request-copy calls | 38 |
| Positive native Linux-I/O calls | 38 |
| Positive raw high-word calls | 142 |

The six per-board results were printed in the complete job log:

| Case | PC | Q35 |
| --- | --- | --- |
| Original `ok` | PASS | PASS |
| Existing `entry-preserve-high32` control | DETECTED | DETECTED |
| Existing `copy-clear-r10` control | DETECTED | DETECTED |

Thus the campaign contains **two positive guests and four control guests**. The four controls are recorded with their existing guest detection semantics; they are not described as ordinary normal-return host calls.

The summary appears twice, at 13:25:01.6921744 and 13:25:01.7211852 UTC. Static inspection of the bound test shows why: the isolated workspace worker and the outer wrapper both print the same completed report. **It is one six-guest campaign, not twelve guests.** The positive counters similarly appear once in this evidence inventory. The Linux reference's separate board activity is not added to the combo's six-guest count.

## Pinned Linux reference was configured

The completed job environment explicitly contains all three existing reference variables:

- `HEPTAKERNEL_LINUX_REFERENCE_BUILD`.
- `HEPTAKERNEL_LINUX_REFERENCE_QEMU`.
- `HEPTAKERNEL_LINUX_REFERENCE_QEMU_BINARY`.

The retained build check printed the following observed identity:

| Field | Value |
| --- | --- |
| Linux source commit | `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` |
| Kernel release | `7.3.4` |
| bzImage SHA-256 | `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88` |
| Configuration SHA-256 | `b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8` |
| Lock SHA-256 | `8a0c978b0dfe1a426415a4542de6ce366efb62ff3a733e989f819371343cbd9c` |
| Retained build artifacts reread | 15 |

The exact original build receipt JSON is in `linux-build-receipt.json`. That build preparation receipt itself retains `runtime_qualification=false`; it is not the six-guest test result.

The unchanged `tests/linux_vfs_exec_reference.py` requires PC and Q35, successful normal program exit, 48 actual virtual-address bits, no LA57 capability, observed `no5lvl`, unchanged original ELF bytes, all original prefix results and arguments, all descriptor observations, and the original final file effects. The configured reference path completed within this successful CI job.

Those detailed requirements are **source-backed gate descriptions**. This evidence collector has not independently reread the new artifact's detailed board environment JSON and does not pretend that the short stdout summary contains all of those fields. The full artifact retains the detailed reports for separate readback.

## Exact log and artifact identity

The complete decoded job log, including its leading UTF-8 BOM, is retained as `job-151668218420.log`:

- Length: **159,630 UTF-8 bytes**.
- SHA-256: `454b64b6b31426514be1655133b1fdcd6512fe48d47e1b60e11eb2470f0a5a5f`.
- Complete original JSON records: **9**.

`json-observations.json` retains each original JSON text with its log line and timestamp, avoiding lossy rewriting of integer literals. The run, job, source and artifact metadata are separately retained.

The artifact API and the completed upload log agree on:

| Field | Value |
| --- | --- |
| Artifact ID | `16754768818` |
| Name | `native-linux-vfs-combo-84d9f2833b1a9f72898c668914f0ad47a4a13c52` |
| Compressed bytes | `23113303` |
| SHA-256 | `a5ba9e68d57e889a2b00e7db2347944ee6a2571e7ee709d4f9d5d0f5a8f46d71` |
| Created | `2026-12-14T13:25:05Z` |
| API expiration at observation | `2026-12-21T13:25:02Z` |

[Artifact API identity](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/artifacts/16754768818) is retained in `artifacts.json`. The ZIP was not downloaded for this evidence commit. Its size and digest are matching API/uploader observations, not a claimed independently computed archive-byte hash. No archived code was executed by the collector.

## Relation to the earlier SIGILL failure

The earlier source-`c140549d` job remains a recorded failure. Its precise SIGILL branch remains **UNKNOWN**. This fresh configured-reference PASS establishes the new job's success; it does not retroactively identify the branch that failed in the older host environment.

The intermediate source-`08b849f5` run 49290430817 was cancelled without an assigned runner or executed steps in the inspected job record. It supplies no qualification credit. Historical failure and diagnostic evidence is preserved separately.

## Scope

This is a separate, existing common-entry and linked-I/O guest campaign. It does not establish the default disk runtime's syscall 59 implementation, general faultable user-copy behavior, complete HIA replacement, or completion of the 96, 97 or 98 full matrices. Main's qualified default runtime remains the separately evidenced 87-object runtime. **Full Linux acceptance remains HOLD.**

The collector only read existing API results, logs and source text, then retained JSON/Markdown/log evidence. It did not edit native source, tests or workflows; run local ELF or native code; add probes; or move refs. `manifest.json` binds every other evidence file by UTF-8 byte length and SHA-256 and excludes itself.
