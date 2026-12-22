# Three completed CI cohorts, 2026-12-22

These are actual terminal GitHub Actions observations, with the complete retrieved job logs and job/artifact API responses. The three runs retain their own immutable source commits. Reading, collecting and packaging them started no compiler, native component, or guest execution.

| Cohort | Source commit | Run / job | Actual result |
| --- | --- | --- | --- |
| Current102 cold build and owned-stat guests | `50e9cf0ad23842df536936f1e19dd196e96a31d8` | 51027033681 / 157541206430 | Thirteen original compiler profiles reproduced; complete cold cache gates; eight real PC/Q35 boots and eight saved observations |
| Linux dirent64 batch | `afe741a58c0937cdb7d9a9eff10116296de90b02` | 51045421663 / 157603851096 | Original Core/Kernel/Scalar/Views bootstraps, record controls, native campaign and saved native replay passed |
| Ext2 directory snapshot | `5d75277d09900d0da77016f19c2d4155670d0a6a` | 51052840046 / 157629040644 | Original Core/Kernel/Scalar/Views bootstraps, record controls, native campaign and saved native replay passed |

Run links: [current102](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51027033681), [dirent64](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51045421663), [snapshot](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51052840046).

## Current102 execution accounting

The metadata profile executed four boots, 146 syscalls and completed returns, including 90 metadata calls. The owned-paths profile executed four boots, 122 syscalls and completed returns, including 70 metadata calls. The combined total is eight boots, 268 syscalls and completed returns, and 160 metadata calls. Each saved verifier re-observed its four original traces with zero new guest or compiler execution.

The original cold-cache stage took 2,567.207 seconds and passed its four full commands. This was a fresh hosted bootstrap and graph from the old fixed `50e9cf0` checkout. It is independent of the cancelled AI395 `6ffd63cc` R6 job, which was not restarted, and of later default-runtime R7 evidence from another writer. None of these results promotes current103 or changes the default runtime.

`cold50e9.final-report-log-line.txt` preserves the exact timestamped report line from the full raw log. `cold50e9.extracted-final-report.json` is an independently decoded JSON rendering using Python integer precision. `summary.json` retains the exact linked-image, transport and profile report identities. The original receipts use `/__w/HeptaKernel/HeptaKernel/...` paths. Moving files does not authorize rewriting those receipts or claiming a verification at a new source root.

## Component execution accounting

The dirent64 CI fresh campaign made 1,553 subject native calls, three native controls and 203 actual host Linux `getdents64` calls. Its saved replay made another 1,553 subject native calls and three controls, with zero new host Linux calls. Both have zero guests.

The snapshot CI fresh campaign and saved replay each made 816 snapshot calls, 316 emitter calls, three mutant calls and five native gate calls. Both have zero guests. In each component job, the separate six record controls include two actual HIA compiler processes and one actual Python subprocess timeout. Those controls are not described as source-only or as native owner calls.

## Raw material and external archives

Each `*.job.log` is the full GitHub job-log tool content, including timestamps and its original leading byte order mark. Each `*.api.json` records the terminal jobs and artifact response. The summaries are derived from those records. Successful archive readback lines in the logs describe the checks performed by the original workflow.

The complete current102 ZIP, artifact 17542397613, was subsequently downloaded to `ssh://ai395/home/qq/.heptakernel-active-6caa/ci-cold50e9-evidence-r1/artifact-17542397613.zip`. Its actual full 328,848,366-byte contents matched SHA-256 `72de667929ac66fb9d3bed98e7d86ff0bc96135c70a5f3e1748cbd6ce36004f7`. Its ZIP inventory and original readback JSON were inspected. At the time this packet was frozen, a new full inner-payload readback or qualification replay had not been completed. The original workflow's inner gzip is 328,708,549 bytes, SHA-256 `3aa934f61b83bfc2c819a34371d8e86f9764bd62ba5b224d9b3b65191c11bd68`, with 44,024 members. It is intentionally not duplicated in this small packet.

The dirent64 and snapshot artifact ZIP metadata are retained in the API responses and summary; those ZIPs had not been downloaded during this collection. Their original workflow full inventory/hash/size/mode checks are visible in their job logs. This packet's own archive has a separate full-member readback receipt.

All three cohorts leave full Linux acceptance at `HOLD`. The current102 reports explicitly retain `default_runtime_integrated=false`. The component runs establish their stated bounded native contracts, not a complete filesystem mount, descriptor owner or default syscall integration.

The primary [root review](root-review.json) independently checks all eleven packet members, decodes the complete original result lines with Python integer precision, and matches the three job conclusions to its own [run API observations](root-api-runs.json). This additional collection performs no compiler, native component or guest execution.
