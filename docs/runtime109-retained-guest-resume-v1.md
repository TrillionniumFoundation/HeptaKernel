# Resume the retained runtime109 guest campaign

## Purpose and current evidence

The retained runtime109 artifact contains a completed 109-object build and
the complete original runtime105 baseline qualification. Its prior guest
entry stopped at a source-root boundary before the 45-case runtime109
campaign could run. The original-root provider fix is published in commit
`b000d39d7083b8dc66ea7090698d76012a31237c` and described in
[runtime109-retained-provider-v1.md](runtime109-retained-provider-v1.md).

This new entry restores the retained bytes at their recorded roots and invokes
the original full guest runner through the separate corrected provider
boundary. Original images, reports, recorded clocks and build inputs remain
unchanged. The wrapper schedules no kernel build or relink stage. Recursive
original readers can compile admission objects or call native gates; their
unmeasured invocation totals are explicitly `null`.

The complete archive inspection and 32 pure regression checks have passed.
Hosted run 53285799301 restored and rechecked all archived roots, then failed
in the original whole-image verifier because two nested proof documents were
missing from the restored runtime109 source root. Both exact documents are
already present in the nested runtime105 archive. The corrected restorer
binds all 215 distinct nested proof dependencies and restores those two
identical archived files. The corrected full45 campaign and original saved
semantic replay are pending; runtime109 remains unqualified here.

## Original evidence identities

The input is failed workflow
[53261834093](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53261834093),
whose head was `33eb1772c7de1a311ec491fef1376dbc0664f26c`.
Artifact `18457110826` is required in its entirety:

| Original input | Bytes | SHA256 |
| --- | ---: | --- |
| GitHub ZIP | 232954794 | `e9503f1e5024ebd02e6d0b775513064be7b0ea95d00ba316de3fb9734adbb232` |
| Outer tar.xz | 229426212 | `a5f5feb1fd5508dc57bf7247f0a3c6cb2c21fd901510a566410d90cf0cc4e36d` |
| Outer archive index | 3528206 | `62d23fb336a0b985869ecacfd830bd00ec65b8287b2e2a3d4df72b0fe1ed0a61` |
| Nested runtime105 tar.xz | 71779236 | `61899e1cc6fe9975d259bc9ca329f48493b867d0e2c57c9b0a4d3118077b9970` |
| Nested runtime105 index | 16739092 | `0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605` |

The implementation checks all archive pins, source pins and exact original
root names before installation. File modes come from original evidence.

| Role | Required original path |
| --- | --- |
| runtime109 evidence | `/__w/_temp/umask-runtime109-53261834093-1` |
| runtime105 evidence | `/__w/_temp/production-kernel-entry-v3-52919358826-1` |
| runtime105 source | `/__w/HeptaKernel/HeptaKernel` |
| runtime109 source | `/__w/_temp/umask-runtime109-source-53261834093-1` |

Installation requires all four destinations to be absent. The workflow
checks out the new consumer in a separate directory, verifies its location,
moves it to a fresh temporary root and removes only the now-empty checkout
parent. Existing source trees and evidence are never overwritten.

The restorer preserves the 971 recorded runtime109 build source identities:
617 original runtime105 sources and 354 runtime109 sources. It assembles
618 runtime105 source files including the separately recorded provider, and
7917 runtime109 consumer/source files including the fixed out-of-closure
provider helper. The original provider bytes stay archived. A separate
ten-file consumer manifest binds the new entry and provider boundary.
The additional two files are the original fault-stack and syscall-stack
proof documents. Their bytes are bound by both the original runtime105
source identities and the original runtime109 nested proof identities.
Historical build reports are not rewritten.

## Actual data inspection

Inspection job `1a2d5e046b0-2493-128d` passed on ROG after checking both
complete archives, without installing any of the four original roots:

| Archive | Members | Expanded payload bytes |
| --- | ---: | ---: |
| Outer runtime109 | 16589 | 1080415210 |
| Nested runtime105 | 34448 | 1159426413 |

The inspection report is 10845 bytes, SHA256
`ecbd3324ab6d831d9bf9636a93d8ded356cfdda4a6bf225989d56c91ce52bc53`.
Its source plan is 3807824 bytes, SHA256
`428f41ebdc6f514f9f6555d8f1e614ba34cd13278bac0b54ff1794a2b7e2a1dd`.
The operation executed no HIA compiler, native subject or guest.

The initial accounting revision changed only the new runner and its tests.
Its original archive inspection and review remain preserved. The original
accounting review is available in
[review-accounting-r3.json](../validation/runtime109-retained-guest-resume-v1-20270102/review-accounting-r3.json).

## Execution contract

The wrapper schedules three original stages: source check, full45 guest entry
and complete saved replay. Each stage records exact argv, source cwd,
explicit environment, executable identity, monotonic interval, output
identities, exit status and process cleanup.

Qualification requires the complete original campaign:

| Required result | Count |
| --- | ---: |
| Retained runtime workloads | 24 |
| Umask cases | 19 |
| Unconnected runtime105 controls | 2 |
| New guest executions | 45 |
| Observed syscall returns in the umask campaign | 184 |
| Observed umask calls | 104 |
| Observed prefix transitions | 16 |
| New guest executions during saved replay | 0 |

The saved aggregate must retain all five original semantic qualification
flags as literal `true`. The wrapper checks all case counts, build/report
identities, current clock binding, unchanged observers, baseline aggregate
and the final complete output manifest. Failures retain their diagnostics and
remain unqualified.

The original complete 24-case runtime105 baseline is checked from retained
evidence. Its new baseline-qualification boot count is zero. The two
unconnected runtime105 controls in the new45 campaign are still required and
included in those 45.

Execution accounting separates measured outer scheduling and unknown inner
work:

```json
{
  "scheduled_kernel_build_or_relink_stages": 0,
  "inner_hia_compiler_invocations": null,
  "inner_native_admission_calls": null,
  "inner_reader_invocations_counted": false
}
```

Tests reject replacing unknown counts with zero, a boolean, a nonzero integer
or a string. The separate pure-data wrapper readback explicitly scopes its
zero new compiler count to that operation alone.

## Regression and hosted environment

The original 26-test run, job `1a2d5ee595c-2493-1377`, passed. The proof-closure
revision adds six regression methods; all 32 tests passed. They cover archive
names, member types, duplicates, modes, bounds, complete stream endings,
source selection, original execution specifications, saved semantic flags
and invocation accounting. The dedicated workflow also runs the 27 published
original-provider regressions.

The workflow uses the pinned original Debian container and package versions.
Python must be exactly `/usr/bin/python3.13`, 6832784 bytes, SHA256
`889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9`.
The restorer checks the full original tool closure against both build reports.
Artifact download selects only the fixed run, metadata and ZIP and removes
authorization on redirects.

Each original guest or replay subprocess has a 14400-second bound; the job
has a 360-minute total limit. Timeouts remain failures. Original sources and
archive custody are rechecked after the campaign, including after failures.

The final archive preserves file and directory modes and rereads every
payload plus the complete XZ and tar ending. A separate diagnostic upload
retains the raw new execution directory if complete packing fails.

## Reproduction

Use the
[dedicated workflow](../.github/workflows/hia-runtime109-retained-guest-resume-v1.yml)
in the pinned clean container. Data-only inspection is also available:

```bash
python3 -I -S -B tools/restore_hia_runtime109_guest_resume_v1.py \
  --zip /absolute/download/original.zip \
  --run /absolute/download/run.json \
  --artifact /absolute/download/artifact.json \
  --output /absolute/new-inspection \
  --inspect-only
```

The workflow restores without `--inspect-only`, then invokes the new runner
with the restoration receipt. Each destination must be fresh, every original
byte must still match, and optimized Python is rejected. The full Linux
replacement status remains `HOLD`.

## Hosted failure and complete proof-dependency correction

Run [53285799301](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53285799301),
job 165018845847, passed restoration, original-source custody, final custody,
and complete archive readback. Its guest stage failed inside
`composition.verify -> fault_stack.prove -> source_paths`, before the guest
loop. The exact error was the absent original fault-stack document.
Inspection of all nested proof identities also found the syscall-exit stack
document missing.

| Required original document | Bytes | SHA256 |
| --- | ---: | --- |
| `docs/native-disk-init-fault-stack.md` | 11965 | `900a324d19076a4cfcc560d8ff3932bbe7fb7c2913b5122f1ad9a7dd48e59ee5` |
| `docs/native-disk-init-syscall-exit-stack.md` | 10538 | `10d188430ab51759cdf076a3d72a5c54971bde84c744b698ccf6bcc54cb2c81f` |

Both are taken from `entry/runtime105/inputs/docs/` in the already pinned
nested archive. Each has recorded mode 0644. The complete original fault,
syscall and callback proof dependency maps contain 14, 212 and 215 entries,
respectively, with 215 distinct files in their union. Every duplicate must
have the same complete identity. Every existing candidate dependency must
match; only these two absent paths can be supplemented. Missing, conflicting,
wrong-mode or unrecorded inputs fail before installation. The protected
source set includes all nested proof inputs and the original 971 top-level
build inputs.

The [actual original-report review](../validation/runtime109-retained-guest-resume-v1-20270102/proof-closure-r2.json)
reconstructs the plan directly from the original archived reports and indexes.
All 971 build rows and every prior source row retain their original bytes
and modes. It executes no HIA compiler, native subject or guest. The original
runner, observers and all45 acceptance requirements are unchanged.

The failed run's archive preserves 98 members. Artifact 18461977821 is
533248075 bytes, SHA256
`66be36fa4069d57fdddd86e2fcb5ab5407a9628c88442ba1ceed2a97036b989c`.
Its inner tar.xz is 533230056 bytes, SHA256
`65cb9bd1631f73856bc8b818017691be39041748abd0bcff4dc47b42da641825`.
A subsequent download checked both complete hashes and the selected diagnostic
payloads against the original index. The hosted FAIL outcome is preserved.

The workflow now prints bounded original stage stderr in the ordinary job
log. After final custody and artifact upload, a separate last step restores
only the ephemeral workspace directory's traversal mode from 0700 to 0755.
This addresses the runner's observed inability to enter its working directory
when stopping the container. It changes no source-file bytes or modes and no
archived result. The strict restoration custody interval has already ended
before this cleanup action.
