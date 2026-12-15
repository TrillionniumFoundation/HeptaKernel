# Task-pair push trigger audit

This is a read-only source audit. It creates no runs and changes no source, workflow, permissions, refs or gates.

## Exact decision

For the push from `10c363047c13fc5bdb9960de4d361cd9133ea8d2` to `1fd8f69dc370c32ec4b708030534e596ad240916` on `codex/hia-task-pair-main-20261215`, only **native-task-pair-normal.yml** matches. All **280** workflow bodies were read: 279 inherited from main plus the new workflow. Their **2,597,461 bytes** reproduce all 280 Git blob hashes. The exact two-tree comparison has **182 additions**, no overwritten or deleted existing blobs, and **41** new commits; the sixteen implementation additions are the unchanged task-pair package. All remaining 166 files are history/evidence.

The same exact changed paths on `main` match **55 workflows**: 54 existing workflows and the new normal task-pair workflow. The sixteen implementation files already account for all 55 matches; the history/evidence-only additions add no further workflow.

**A normal-only narrow branch does not establish a normal-only main push.** Eight matching existing workflows contain concrete deliberate-fault or protected-memory execution paths, listed below with source identities in `execution-scope-findings.json`. This does not mean all 55 workflows have received an approval rejection. No approval decision is fabricated. These are existing scope differences discovered through source inspection.

No current main path or workflow direct reference matching the stopped streaming-SHA or heap-ownership components was found. The existing single-block SHA-256 compression, one-shot digest and ordinary brk planner are separate components. Their names must not be merged into the stopped work's identity.

## Exact matching method

The audit reads all top-level `.github/workflows/*.yml` / `*.yaml` files from the nontruncated pinned trees, retains parsed push filters and recomputes each complete source Git blob. All observed trigger sections use the supported simple mapping/list forms, with no unresolved YAML forms. The actual filters need only literal, `*` and `**` matching; there are no negative/exclusion or character-class patterns. Branch and changed-path conditions are both required, in accordance with [GitHub's workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushbranchestagsbranches-ignoretags-ignore).

Narrow-branch exclusions: **205** fail the branch filter, **57** fail their path filters, and **17** have no push event. There is no `workflow_run` or `repository_dispatch` event in this set, and no explicit workflow-dispatch command was found in the bodies. The new workflow's branch/ref concurrency group is unchanged and its cancel-in-progress setting is false.

This predicts eligibility for this concrete push. It is not a GitHub scheduler or runner result. A later pull request, tag, altered change set, changed workflow or exceptional server-side diff evaluation is outside the exact count. No test was disabled, trigger edited or gate skipped to obtain the narrow scope.

## Existing execution scope found on main

- **Callback observe:** the workflow requires eight deliberate host faults; its host invokes the publication probe and checks SIGSEGV.
- **SHA-256 compression and one-shot digest:** both invoked hosts enter protected-shape campaigns using inaccessible pages. These are not streaming-SHA.
- **Foundation verify:** directly invokes the unchanged guard-page campaign.
- **Default-87 full runtime:** retains the mprotect fault campaign with four expected guest page faults. No default-98 success is inferred.
- **VFS iovec:** directly invokes the protected-buffer campaign.
- **Three boot coordinators:** activation-start, paging-activate and stop-start hosts all enter their protected-shape campaigns; original privileged objects are not host-loaded in these campaigns.
- **Usercopy:** explicitly invokes supervisor-copy fault guests. Its source controls say no binary is patched, so this audit does not mislabel those controls as observed patched-machine-code execution.

The separate fault-stack workflow is **static**: it explicitly requires zero QEMU boots and zero altered-image executions. A filename containing “fault” alone is not evidence of executed faults. Likewise the ordinary fault-publish and brk planners must be classified by their actual entrypoints rather than their names.

All **498** run sections of the 55 eligible workflows are preserved verbatim as JSON data for review. Fifteen directly relevant dependency bodies were read and rebound to their Git hashes. The eight findings are a sufficient source-backed scope blocker; the remaining transitive program graph has not been certified free of every possible protected or altered-code path.

## Main workflow inventory

Timeouts are existing job budgets in minutes, not measured execution durations.

| Workflow file | Timeout | Source-review scope |
| --- | ---: | --- |
| native-disk-init-fault-stack.yml | 45 | static altered-image analysis; explicit zero execution |
| native-ext2-vfs-syscall.yml | 180 | existing deliberate guest page-fault execution |
| native-hia-anoncall.yml | 60 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-arch-prctl-plan.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-bootcall.yml | 60 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-brk-plan.yml | 30 | ordinary brk plan; distinct from stopped heap-ownership |
| native-hia-callback-finish.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-callback-observe.yml | 45 | existing deliberate host-fault execution |
| native-hia-checked-subviews.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-compact.yml | 60 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-exec-fd-plan.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-exec-image-plan.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-exit-publish.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-fault-publish.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-kernel-buffer.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-kernel-segments.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-nonblock-host.yml | 60 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-privileged-coordinators.yml | 60 | existing protected-memory probes |
| native-hia-sha256-digest.yml | 45 | existing protected-memory probes |
| native-hia-sha256.yml | 45 | existing protected-memory probes |
| native-hia-static-disjoint-views.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-task-terminal-wait-linux-reference.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-task-terminal-wait.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-task-wait4-plan.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-hia-tlscall.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-irq-user.yml | 25 | existing workflow; full run text retained, no transitive normal-only certification |
| native-kernel-rf-irq.yml | 25 | existing workflow; full run text retained, no transitive normal-only certification |
| native-linux-syscall-request.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-linux-vfs-combo.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-linux-vfs-entry.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-linux-vfs-io.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-linux-vfs-preadv2.yml | 60 | existing workflow; full run text retained, no transitive normal-only certification |
| native-usercopy.yml | 35 | existing deliberate guest-fault execution |
| native-vfs-exec-io-syscalls.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-exec-pio-syscalls.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-linked-io.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-open-packet.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-replace-syscalls.yml | 25 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-scalar-syscalls.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-syscall-capture.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-truncate-syscalls.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-unified-replace.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-vfs-unified-router.yml | 60 | existing workflow; full run text retained, no transitive normal-only certification |
| native-virtio-blk-access.yml | 20 | existing workflow; full run text retained, no transitive normal-only certification |
| native-virtio-blk-flush.yml | 20 | existing workflow; full run text retained, no transitive normal-only certification |
| native-virtio-blk-legacy.yml | 20 | existing workflow; full run text retained, no transitive normal-only certification |
| native-x86-tls-set-commit-normal.yml | 45 | existing workflow; full run text retained, no transitive normal-only certification |
| verify.yml | 15 | existing protected-memory probes |
| vfs-guest-file-exec.yml | 20 | existing workflow; full run text retained, no transitive normal-only certification |
| vfs-guest-file-reexec.yml | 20 | existing workflow; full run text retained, no transitive normal-only certification |
| vfs-iovec.yml | 30 | existing protected-memory probes |
| vfs-native-exec-return.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| vfs-native-reexec-return.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| vfs-native-return.yml | 30 | existing workflow; full run text retained, no transitive normal-only certification |
| native-task-pair-normal.yml | 45 | unchanged bounded normal task-pair matrix |

## Evidence and limits

`workflow-source-identities.json` contains 280 complete-workflow source byte counts, SHA-256 values and independently reproduced Git blob SHA-1 identities. `workflow-push-filters.json` retains every parsed push filter and event name. `workflow-push-matches.json` records every decision and exact matching path/pattern. `changed-paths.json` binds all 182 additions; `main-workflow-run-steps.json` retains the exact selected run bodies. Source excerpt line numbers refer to the immutable pinned source, not this evidence copy.

This audit executed **zero** repository programs, generators, compilers, native subjects, providers or guests. It grants no new kernel, task-authority or full-Linux qualification. Existing CI results remain attached to their original commits. Full Linux acceptance remains **HOLD**.
