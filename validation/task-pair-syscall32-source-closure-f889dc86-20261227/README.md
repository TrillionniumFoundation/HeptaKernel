# Syscall32 source-closure repair: complete local validation

The repaired source tree passes **710 native host calls and all 32 PC/Q35 guest boots** with the original observers, saved-data replays and aggregate acceptance gates. Local QEMU 10.2.1 compatibility and the independent pinned QEMU 10.0.13 GitHub run both pass. The earlier local snapshot remains unchanged, and the completed pinned CI evidence is recorded separately.

## Exact tested source

| Identity | Value |
| --- | --- |
| Published base | `f889dc86e273c2a0163cd557ed8c3b00cc2fa18d` |
| Local commit | `21b88567b6ba15244853b0689edfc8053596f3ff` |
| Complete tree, identical for both | `ccae6290d9d3a18d5b9f79d226b659147e55404a` |
| Host and worktree state | `ai395`; tracked and untracked source state clean |

The local Git tree was compared with the published commit's Git tree object. This directory adds validation records only; the tested source is the base above. [report.json](report.json) retains exact commands, return codes, report paths and hashes, and all 238 distinct source-file identities across the verified roles.

## Results

| Stage | Observed result |
| --- | --- |
| Source gates | 10 preserved originals, 9 deterministic outputs, 7 source tests, 7 QMP tests and 29 CI regression tests pass |
| Native host | Attempted, actual, raw-observed and verified calls all **710**; 205 scenarios, including 40 normal lifecycle scenarios |
| Retained storage | 685 root reuses; 1,325 allocations |
| Static images | 16 images; 19 native objects per image; all 64 original stack graphs pass |
| Prepared observations | 16 independent models and 16 prepared source cases pass |
| Actual guests | 16 cases on both `pc` and `q35`: **32 boots**, without filtering |
| Saved replay | 710 host calls and 240 guest owner entries reread; zero new calls or boots credited |
| Fresh canonical workers | Native, host, image, prepared, source-prepared and guest all pass |
| Aggregate gates | Original `check_counts`, `check_links` and `check_observations` pass on actual reports |

Guest totals meet the original requirements: **240 owner entries**, 32 init entries, 32 PIT entries, 176 syscall entries, 112 completed syscall returns, 16 restored parent continuations and 32 terminated bounded children. Verification compares all 208 trace rows (5,701,632 bytes), 40,960 final authority bytes, 786,432 parent/child bytes and 128 status copyout bytes. The observers, provider requirements, stack thresholds and 710+32 acceptance requirements were unchanged.

## Complete source closures

| Fresh worker | Canonical source identities |
| --- | ---: |
| Native | 189 |
| Host | 191 |
| Image | 236 |
| Prepared observation | 236 |
| Source-prepared through the original image producer | 236 |
| Guest | 236 |

The fresh workers independently enumerate the original producer's `source_paths()`, compare complete paths, lengths and SHA-256 values, and reread them after original verification. The JSON groups the complete file identities by role membership; their union is 238 files. Source-prepared has no `source_inputs` member, so its worker uses the original image producer's closure. Image, prepared and guest source identities are equal.

## Local emulator and earlier GitHub snapshot

Local execution used **QEMU 10.2.1**, package `1:10.2.1+ds-1ubuntu3.3`, at `/usr/bin/qemu-system-x86_64`.

- Actual binary SHA-256: `fa552a45c337a88fe71e1e1af9ebace875f30e88685a6986d9406c92efaf44cb`.
- Pinned CI binary SHA-256: `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
- The original guest command and read-only observer accepted the local binary without changing the separate CI emulator gate.
- At **2026-12-28 00:50:56 UTC**, [source-contract run 52194431917](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52194431917) is **completed / success**.
- At the same snapshot, [pinned native/guest run 52194432036](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52194432036) has advanced from queued to **in progress**, executing its 710-call host step. Exact emulator installation, source gates, compiler bootstraps and native graph construction passed. Final pinned CI qualification is pending.

## Pinned CI completion

[Run 52194432036](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52194432036), job `161401455433`, completed with **success on every step** for the exact base `f889dc86e273c2a0163cd557ed8c3b00cc2fa18d`. The final original receipt reports `status=PASS`, `ci_qualified=true`, 710 verified host calls, 32 verified guest boots and 240 verified owner entries. Its fresh source counts are native 189, host 191 and image/prepared/guest 236. The binary matches the pinned QEMU SHA-256 above.

- Artifact ID: **18010982305**.
- Archive bytes: **86,543,702**.
- GitHub-reported archive digest: `sha256:f59d82dd285cf0f6e345e620f517c9bb5f6e1b6e41f0e3e1d5f6c0084ddf259d`.
- Artifact expires at `2027-01-04T00:56:40Z` according to the API.

The JSON's separate `pinned_ci_completion` records the artifact metadata, every completed job step, original final receipt fields and its input report hashes. This independent CI result does not rewrite the earlier local emulator identity or its `ci_qualified=false` scope.

## Integer transport verification

The report retains the original Python JSON text and appends metadata without converting its case values through JavaScript numbers. Python compares all original fields with exact types and compares all 16 cases against the canonical source matrix, saved image cases, saved observation models, guest report and pinned CI receipt. All **22 case fields above 2^53** retain their exact decimal values. No native subject or guest is rerun for this transport check. The unintegrated draft commit `14b442b1cdcc2a701b4fbff8bd15d8ab668b0758` contained lossy JSON numbers and is superseded by this record.

## Evidence and limits

The JSON records byte lengths and SHA-256 values for every input report, fresh worker result, local compatibility record and static readback. Full raw observations remain on `ai395` at the recorded absolute paths. This directory contains the reviewable summary and source manifest; raw dumps are not embedded.

Initial image assembly hit the host's `/tmp` disk quota. A fresh output directory with `TMPDIR` under the worktree build directory passed. No compiler lock, source algorithm or threshold changed to resolve this environment issue.

Local bounded task-pair execution passes. Default runtime installation, default `wait4`, general scheduling, `fork`, resource reclamation and full Linux acceptance remain unqualified; `full_linux_acceptance` remains `HOLD`. See the [repair explanation](../../docs/native-task-pair-syscall32-ci.md) for the source-pin and canonical-closure changes.
