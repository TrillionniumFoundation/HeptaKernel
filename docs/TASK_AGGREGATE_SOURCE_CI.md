# Aggregate owner Python SOURCE CI

Status: **unexecuted CI candidate**. The frozen driver, interpreter, HIA subject, fixtures, five case parts and host SOURCE request remain unchanged. Root owns publication and any later dispatch.

## Entry and isolation

The new `.github/workflows/task-aggregate-source.yml` has only a manual `workflow_dispatch` trigger. Publication alone does not dispatch it. It uses a GitHub-hosted `ubuntu-24.04` runner and the repository's existing pinned checkout/artifact actions.

The independent Make entry is:

```sh
make -f tools/task_aggregate_source.mk check-task-aggregate-source TASK_AGGREGATE_SOURCE_OUTPUT=/absolute/existing-parent/fresh-output
```

The output must be absent, canonically spelled, absolute and outside the checkout. Its parent must exist. Symlink components, dot/dotdot spellings, repeated separators and checkout/output overlap are rejected. No earlier attempt is removed or reused; no default Make target changes.

The launcher validates nine exact checkout files before creating output, copies their original bytes into private 0600 single-link files, rereads them and runs the original driver exactly once. It supplies the unchanged 3,285-byte selection, Git `e997eea766ec0fd6a600ac758805f12c3715048c`. Case parts are never parsed and rewritten by the launcher.

| Role | Checkout path | Frozen Git |
|---|---|---|
| subject | `src/task_aggregate_owner_plan_v1.hepta` | `61e004b33c91a8a4e34abd02273dd14a0f01aa49` |
| vm | `tests/task_aggregate_source_vm.py` | `7704818d957f205892305e6d6560899382b31ce8` |
| conformance | `tests/task_aggregate_source_conformance.json` | `f14660bf354ee73bd591db92236df2d6a1bbd722` |
| complete260_part0 | `tests/task_aggregate_source_cases.part-000.jsonpart` | `ca85846d7b552c562787ec37679ab62a26c2d571` |
| complete260_part1 | `tests/task_aggregate_source_cases.part-001.jsonpart` | `ce5578cfb0e3e9a709048ad1c45ba15ac7db555a` |
| complete260_part2 | `tests/task_aggregate_source_cases.part-002.jsonpart` | `778d17cb02ef9bf7aeb83b931ca92514475d0e3f` |
| complete260_part3 | `tests/task_aggregate_source_cases.part-003.jsonpart` | `ef532bfc240504b9dbc712d786cdf4144a24183f` |
| complete260_part4 | `tests/task_aggregate_source_cases.part-004.jsonpart` | `bb5796b544ac145869ba1e72f539b6de1e572a93` |
| driver | `tools/run_task_aggregate_source.py` | `41d3555ba82bd848fee3fb1619169993a2e2bfb7` |

The nine inputs total 4,629,993 bytes. Their private basenames exactly match the original driver. The fresh child base is `workspace/task-aggregate-owner-plan-v1-source-r1`. The driver creates its own base and `source-controls-r1`.

## Child execution contract

The sole child is the current Python executable with `-I -S -B`, the copied original driver, and its one base argument. The environment is exactly `LC_ALL=C.UTF-8` and `TZ=UTC`. Before exec, the launcher sets `RLIMIT_AS` to 1,073,741,824 bytes and nice to 10. The subprocess timeout is 1,200 seconds, with no retry. No CPU quota is added. The job timeout is 25 minutes, allowing checkout and artifact retention.

These are CI Linux mechanisms, not a claim of identical host cgroup/accounting or host-runtime durable semantics. The actual Python executable/version is recorded. HIA fuel stays 65,536 instructions/8,192 blocks, four frames, 16 physical words, six public physical words and 64 instructions per block.

The workflow calls no compiler, native binary, QEMU, guest, selected/default runtime, lease/domain harness or privileged execution. It does not fetch code objects through an API at runtime.

## Outputs

The frozen driver produces **eight** files: five critical files (`report.json`, `inputs.json`, `unittest.stdout.txt`, `unittest.stderr.txt`, `unittest.log`) and three JSONL files (`task-cases`, `language-conformance`, `observer-refusals`).

The launcher adds four files at the output root: `selection.json`, `driver.stdout.txt`, `driver.stderr.txt`, `ci-run.json`. Nine exact staged inputs remain in `workspace`. These are not the host runtime's thirteen process durables. GitHub run/job logs and artifacts are separate provenance.

Success requires the actual driver report to show five unittest methods, zero errors/failures, 260 inputs/two entries/520 task rows, 134 language rows and 13 observer refusals: 667 raw rows. The planned counter subset is 135 parses, 578 calls, 554 returns and 170,308 stores. These are future assertions, not measured results of this candidate. The real unittest transcript is `unittest.log`; stdout summaries do not replace it.

A nonzero exit, timeout, pin/metadata change or report mismatch fails the job. Outputs are retained on failure. The independent raw-data reader is a separate gate. This entry does not prove source-load order, merged memory/loan ordering, missing failure traces, physical reclamation or native/kernel qualification.

## Lineage and publication

Workflow and Make text derive from the existing task-pair SOURCE-only entry; the review includes complete parent/new text and reversible edits. Six launcher helpers are byte-identical to the frozen aggregate driver. Historical task-pair CI success applies only to that component.

Review basis: main `f64d2db6ee7745f7a59bfd4e6d38c713f3ac32ca`. Canonical dependency manifest: `260951e92f4daa816e4ef0382a57524c49cd4ecd`. Required frozen inputs must be published at the exact paths above before a future run can succeed. This integration does not amend those inputs or the existing host request.
