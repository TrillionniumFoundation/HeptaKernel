# Ordinary owned-buffer waitid normal-step and siginfo composition

This entry point qualifies one ordinary HIA composition against three buffers owned by its host process. It stages the normal wait result and siginfo, then checks publication, refusal preservation, retained-buffer histories, provider witnesses, and caller controls. A successful run remains a bounded component result with `full_linux_acceptance=HOLD`.

The six component source identities are frozen from commit `fe2fecd7295cb2f1583f2a9ea9f6cf9d5828dfab`. The builder is the reviewed 32,166-byte source-only import-parse-cache revision, Git blob `e4ddbac4d21ff3f1b39fd943004ac41ed08736c9`; the 63,054-byte host is unchanged, blob `24a9280ba760ed67047bfdde21bb43f9bdb0f616`. The cache holds bounded immutable import-name tuples keyed by exact freshly read bytes. Dependency membership, all current and saved source bytes, and the host/builder AST checks remain fresh. Its source-only review does not qualify a native run or its runtime budget.

## Six independent commands

Use Python 3.12 with assertions enabled. Every recipe supplies `-I -S -B`. Each target is independent and has no prerequisites, so choosing one phase cannot implicitly build a compiler, run host entries, or replay observations.

| Target | Exact program and mode | Result required |
| --- | --- | --- |
| `check-task-waitid-normal-siginfo-step-source` | `tools/author_task_waitid_normal_siginfo_step.py --check src/task_waitid_normal_siginfo_step.hepta` | `SOURCE_REPRODUCTION_MATCH`; no compiler or component entry |
| `prepare-task-waitid-normal-siginfo-step` | `tests/test_task_waitid_normal_siginfo_step.py --prepare-only --output PREPARED` | `PREPARED`; model/plan only |
| `build-task-waitid-normal-siginfo-step-native` | `tests/task_waitid_normal_siginfo_step_build_support.py --core-compiler CORE --disjoint-compiler-dir DISJOINT --output NATIVE` | Fresh `COMPILED` five-object graph |
| `verify-task-waitid-normal-siginfo-step-native` | Same builder with `--verify-only NATIVE/report.json` | `NATIVE_REPORT_VERIFIED`; no new HIA compilation or component entry |
| `test-task-waitid-normal-siginfo-step` | Host with `--native-report NATIVE/report.json --output HOST` | Original observed `PASS` with `host_qualified=true` |
| `verify-task-waitid-normal-siginfo-step-saved` | Host with `--verify-only HOST/report.json` | `SAVED_OBSERVATIONS_VERIFIED`; complete saved-data verification without new component entries |

Run the Make fragment directly when selecting a phase:

~~~sh
make --no-print-directory -f tools/task_waitid_normal_siginfo_step.mk \
  check-task-waitid-normal-siginfo-step-source
make --no-print-directory -f tools/task_waitid_normal_siginfo_step.mk \
  prepare-task-waitid-normal-siginfo-step
~~~

The build, host, and saved targets must be selected separately after their required original inputs exist. Output directories must be new: the underlying programs refuse to overwrite an earlier campaign. A source-only command does not install or bootstrap toolchains.

All settings have the prefix `TASK_WAITID_NORMAL_SIGINFO_STEP_`:

| Setting suffix | Default |
| --- | --- |
| `PYTHON` | `python3.12` |
| `CORE_COMPILER` | `build/core-compiler/native-compiler` |
| `DISJOINT_COMPILER_DIR` | `build/link-disjoint-compiler` |
| `PREPARED_OUTPUT` | `build/task-waitid-normal-siginfo-step-prepared` |
| `NATIVE_OUTPUT` | `build/task-waitid-normal-siginfo-step-native` |
| `NATIVE_REPORT` | `$(TASK_WAITID_NORMAL_SIGINFO_STEP_NATIVE_OUTPUT)/report.json` |
| `HOST_OUTPUT` | `build/task-waitid-normal-siginfo-step-host` |
| `HOST_REPORT` | `$(TASK_WAITID_NORMAL_SIGINFO_STEP_HOST_OUTPUT)/report.json` |

Paths in the recipes are quoted. Invoke from the repository root. Integration into the main Makefile is one additional line:

~~~make
include tools/task_waitid_normal_siginfo_step.mk
~~~

Retain the existing Makefile and its other entries.

## What the native graph must actually demonstrate

The native builder freshly compiles the caller, normal step, admission provider, terminal-wait owner, and siginfo formatter. There are five source pairs and ten HIA compiler invocations for those pairs; bootstrap and admission-tool compilation costs are recorded separately.

The original measured graph must have five objects, 15 ABI records, six external relocations, and nine ordinary exports. The metadata section must be exactly 4,960 bytes, alignment eight, with record counts `[3,5,1,5,1]` in the explicit caller/normal/admission/owner/formatter order. The verifier compares every complete object text against linked text, changing only the six declared rel32 slots, and checks all nine preserved exports.

Stack analysis follows all nine complete export call graphs. Each required bound is `3 * (export_stack_bytes + 8) + 4096`, and the maximum must fit the fixed 65,536-byte capacity. The workflow records the measured maximum and caller-specific bound; it does not substitute a standalone caller-frame estimate or claim an actual kernel syscall stack proof.

## What the host and saved evidence must demonstrate

The campaign has 1,826 outer composition calls: 1,803 baseline entries, 12 provider-witness entries, and 11 caller-control entries. The three provider variants are used through composed entry calls. Internal provider call counts are explicitly unmeasured, and direct provider entry calls remain zero.

The host builds 14 controlled graphs using 28 controlled-source compiler invocations and retains 15 loaded graphs including the original. Successful evidence requires all of the following:

- 1,826 attempts, returns, complete raw records, and verified entries.
- 432 real retained-root reuses, 84 explicit request refreshes, and 5,046 unique retained allocations.
- 3,652 complete source checks before and after entries, with 7,304 fresh host/builder AST parses recorded by the host.
- A complete four-stage ATTEMPT/RETURN/RAW/VERIFIED journal: 7,304 records, plus the 1,826 complete guarded observations.
- 2,571,062 payload bytes per observation side and 701,184 guard bytes per side. Both before and after bytes are retained, including the 832-byte private region.
- Full request, live ledger, public work, private scratch, guard, reuse, refresh, refusal, witness, and control checks during saved verification.

The prepared report has schema `heptakernel.task-waitid-normal-siginfo-step-prepared.v1`; its `metrics` are predictions. The host report has schema `heptakernel.task-waitid-normal-siginfo-step-host.v1`. The saved Python API is `verify_saved(output_directory)` and returns a `status=PASS` summary; the CLI accepts a report path and prints the distinct `SAVED_OBSERVATIONS_VERIFIED` receipt. These interfaces are deliberately checked separately.

No prior Linux comparison is consumed by this entry point. The evidence adds no real Linux wait syscall, task termination, guest execution, pinned-kernel execution, default waitid/x32 route, user copyout, task or UID authentication, concurrent atomicity, or hard-fault rollback qualification.

## Original counters and interrupted runs

The host's `record_progress()` atomically replaces `counters.json` before replacing `report.json`. An interruption can therefore leave the report older than the counters. Execution can also advance beyond the last persisted counters.

The finalizer first copies the exact original counters and report bytes into `build/task-waitid-normal-siginfo-step-source-state/host-final-snapshot/`, preserving separate original and snapshot identities. It records whether each copy remained stable while read. Malformed or missing counters stay unknown; an older report is not used to invent zero counts.

Its observation is explicitly labelled `LAST_PERSISTED_PREFIX_ONLY`. It retains the counter state, last case, attempts, returns, raw records, verified entries, category counts, and source-check count. It records whether the report's fields match, lag, or conflict with that prefix. An absent started marker and absent host files are described as a command not started, without converting an unavailable snapshot into completed execution evidence.

A successful final acceptance requires original host `PASS`, exact `ALL_ENTRIES_VERIFIED` counters, complete saved-journal verification, and equality among current counters, report fields, both preserved raw snapshots, and the finalizer's observations. The prefix alone cannot produce PASS. A timeout retains the observed prefix and failure receipts; this workflow does not retry or restart that campaign.

## CI orchestration, source binding, and budget

The workflow `.github/workflows/native-hia-task-waitid-normal-siginfo-step.yml` retains manual `workflow_dispatch` and adds a `push` trigger. Its branch filter contains only `codex/hia-task-wait-observe-284970-candidate97`; its path filter contains only this exact workflow file. The job additionally requires repository `TrillionniumFoundation/HeptaKernel`, ref `refs/heads/codex/hia-task-wait-observe-284970-candidate97`, and event `push` or `workflow_dispatch`. The configured push filters must both match, as described in the [GitHub Actions branch and path filter reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushbranchestagsbranches-ignoretags-ignore).

The intended launch is one explicit owner-branch push publishing this workflow revision. A later matching push that changes this workflow can launch another run; this configuration does not implement a one-shot latch. There is no schedule trigger or repeated-run loop, and no change to `main` is required. The job keeps `cancel-in-progress: false` for running campaigns. GitHub can still replace an older pending run when a later run enters the same default concurrency queue; pending-run preservation is not implied. See the [GitHub concurrency reference](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).

GitHub documents a default-branch workflow-file requirement for the initial manual-dispatch entry point in its [workflow_dispatch reference](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch). Retaining the manual declaration here does not establish that this nondefault branch can already be dispatched. The owner-branch push supplies a normal GitHub Actions launch path; manual availability remains a separate platform fact to verify.

Publishing this trigger can start the bounded native job. Its first bounded attempt is deliberately selected using the reviewed actual full-module local source measurements from run138, retained in commit `36db586cf54615f8bde5f1a9092958d82801b3a9`. That run called the unchanged published controller component API, prepared the original host model and completed three full current/saved input checks. The separate GitHub source-only CI run remains pending at this publication; local measurements do not substitute for its result. These observations support an initial bounded attempt and do not establish a completed native campaign or a qualified whole-campaign budget. The job continues to use Ubuntu 24.04, Python 3.12, contents-read permission, and the same pinned checkout/upload action commits.

The source gate verifies all six exact source bytes and Git blobs, discovers the actual dependency closure, and preserves copies bound to the running commit. The reviewed candidate currently has 202 dependency files; the gate recomputes membership instead of accepting a fixed supplied superset. It additionally binds the Makefile, fragment, workflow, host document, bootstrap scripts, and their locks. Finalization and acceptance recheck original source bytes, saved copies, Git identities, Python, ordinary build-tool identities, and toolchain source commits.

The existing Core source pin is `f33d8da316de8fdf27b504371f1a5310997ff548`; the existing kernel producer source pin is `565ee9bb13c06e6aaf748611747617379b76c4c2`. The original Core, kernel, and disjoint bootstrap commands and locks are preserved.

Every wrapped phase retains a started marker, exact command text, stdout, stderr, and exit code in its own command files. Shell noclobber prevents replacing prior phase evidence. Native and host failures remain failures. Final observation and artifact retention run with `if: always()`; job cancellation or infrastructure loss can still prevent a final artifact, so their presence is verified.

| Phase | Process timeout | Step allowance |
| --- | ---: | ---: |
| Source binding | 300 s | 6 min |
| Author reproduction | 60 s | 2 min |
| Preparation | 600 s | 11 min |
| Core bootstrap | 900 s | 16 min |
| Kernel bootstrap | 900 s | 16 min |
| Disjoint bootstrap | 1,800 s | 31 min |
| Native graph | 1,200 s | 21 min |
| Native saved verification | 300 s | 6 min |
| Host campaign | 10,200 s | 171 min |
| Saved host verification | 1,800 s | 31 min |
| Final observation | 180 s | 4 min |
| Acceptance | 900 s | 16 min |

The job limit is 360 minutes, consistent with the [GitHub Actions workflow timeout reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idtimeout-minutes) and [GitHub-hosted runner limits](https://docs.github.com/en/actions/reference/limits). Process timeouts total 319 minutes. Twelve 30-second kill grace periods add six minutes; setup, checkouts, trust, support-file materialization, and upload reserve another 28 minutes. This arithmetic reserves seven minutes against the job cap; the rounded step allowances total 359 minutes.

The earlier instrumented warm check measured about 3.296 seconds per complete source verification; its projection across 3,652 entry checks exceeded the host allowance and remains recorded as an earlier budget concern. Actual local run138 subsequently loaded the full unchanged modules and measured 0.958271604, 1.389671807 and 1.167895390 seconds for three complete checks of 202 current/saved inputs, with the denial hook active and no open/compile event counters. Preparation took 2.674345123 seconds. Projecting the largest of those three samples across 3,652 checks gives about 5,075 seconds; this finite local projection is not a runtime upper bound, includes no compiler/native workload, and does not predict the GitHub runner. The original 10,200-second host command and 360-minute job caps remain unchanged. A complete fresh native campaign and its saved verification are still required; no timeout is accepted as success. See [the exact local result](../validation/wait-family-source-only-local-20261217/run138/result-summary.json) and the complete archived original evidence beside it.

## Revision and evidence status

This third revision uses the published second revision at commit `2094d882dae9c7fc785807f6ceb3feab0d89826f` as its sole byte base: workflow blob `a22d6c67df363aba25e59265b0be658d7b320ef0` and host-document blob `b3927ce00bf8b491ec40f83b6dfc068ceed59346`. It changes only the workflow launch conditions and this documentation. All 19 existing steps, their command bodies, source pins, the 360-minute job limit, and evidence boundaries remain unchanged.

Revision 2 was an explicit reconstruction after the earlier uncommitted 54,742-byte workflow and document were lost with their temporary directory. Those earlier historical identities and checks do not establish the replacement bytes. Revision 2 introduced the published builder binding, original counter-prefix retention, and full success cross-checks preserved here.

The exact revision-3 diff, YAML and shell syntax, and trigger scope must be checked on these bytes. The unchanged Make fragment and finalizer retain their separately recorded revision-2 evidence; source equality does not turn those checks into a native run. Representative local full-module source timing is now retained with an independent readback review; the separate GitHub source-only run and a complete fresh native campaign still require their own actual results. The launch publication includes the exact documentation update and a separate decision record; the reviewed workflow command bodies are unchanged. Existing ordinary formatter CI success and an interrupted local formatter attempt are separate evidence; neither is a native result for this composition.
