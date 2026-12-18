# Boot101 queue diagnosis — saved API observations

Original run **50274393089**, source `4939a0371fe7395458fe2385d8fee8f73277adbd`, remained **queued and unassigned** during the final run/jobs/artifacts read at **2026-12-18 10:37:23–10:37:25 UTC**. Job 155064525688 has runner ID 0, no runner name, no steps and no artifacts. API run_started_at and the queued job's started_at are not evidence of subject execution.

## Immediate resource boundary

The exact workflow requests `ubuntu-24.04`, concurrency group `vm-stat-account-boot101-build-${{ github.ref }}`, cancel-in-progress false, and a 45-minute job timeout. Both previous boot101 runs completed/failure. No holder of this exact workflow/ref group or pending deployment was found. The observed running jobs use other groups and branches.

Runner assignment is the directly observed blocker. Exact account/organization concurrency quotas, cross-repository occupancy and billing state are unavailable through the supported tools. Five visible jobs do not prove a quota of five. The main user-copy job acquired a runner after waitid completed, demonstrating actual scheduler progress.

## Current five assigned jobs

Snapshot ends at **2026-12-18 10:37:41 UTC**. Elapsed time uses assigned job.started_at. run.updated_at is not treated as a heartbeat.

| Run / job | Branch | Run updated UTC | Job start UTC | Elapsed / timeout | Current step (elapsed) |
|---|---|---|---|---|---|
| 50272074175 / 155056696997 | main | 2026-12-18T10:36:23Z | 2026-12-18T10:36:22Z | 0h 01m 19s / 35 min | #8 Reproduce the separate native compiler profiles (0h 00m 06s) |
| 50268545012 / 155054118398 | codex/hia-paging-activate-runtime94-20261218-8fc1 | 2026-12-18T10:29:04Z | 2026-12-18T10:29:04Z | 0h 08m 37s / 180 min | #15 Build runtime94 and qualify paging activation (0h 04m 58s) |
| 50252816750 / 155002810965 | codex/hia-nonblock-default-integration-284970 | 2026-12-18T08:46:56Z | 2026-12-18T08:46:55Z | 1h 50m 46s / 360 min | #32 Run the original102 targets and eight FIONBIO guest histories (1h 11m 31s) |
| 50249161107 / 154980026342 | main | 2026-12-18T07:57:09Z | 2026-12-18T07:57:08Z | 2h 40m 33s / 240 min | #26 Qualify actual boot memory admission and the standalone disk runtime (2h 31m 35s) |
| 50219870643 / 154890579376 | codex/hia-nonblock-default-integration-284970 | 2026-12-18T04:50:49Z | 2026-12-18T04:50:48Z | 5h 46m 53s / 360 min | #28 Qualify actual boot memory admission and the standalone disk runtime (5h 38m 40s) |

Initially active waitid **50264228884 / 155042496447** completed **success at 10:31:19 UTC**, after 13m20s. It is preserved separately, not counted as currently active. No inspected current job exceeds its exact timeout. The nearest arithmetic boundary is NONBLOCK 50219870643 at **10:50:48 UTC**; it still had 13m07s at this snapshot. This warrants only a later read-only check, not a hung-job conclusion or cancellation.

## Complete bd4060f cohort

All 59 rows were initially queued on **main**, event **push**, attempt 1, source `bd4060f29d072f6f406da60d04550220a3ee96d5`, created **2026-12-18T10:02:58Z**. At final repository read, 58 remain queued and 1 is in progress. Full rows are in bd4060f-59-run-cohort.json.

| Run | Workflow | Exact path | Latest status |
|---|---|---|---|
| 50272074428 | Native HIA Linux syscall request normalization | .github/workflows/native-linux-syscall-request.yml | queued |
| 50272074736 | Native HIA Linux syscall-number IO entry | .github/workflows/native-linux-vfs-io.yml | queued |
| 50272074879 | Native HIA TLS-call producer and ordinary transport | .github/workflows/native-hia-tlscall.yml | queued |
| 50272074743 | Native HIA common Linux low32 entry | .github/workflows/native-linux-vfs-entry.yml | queued |
| 50272074848 | Native HIA canonical file execve and actual CPL3 image replacement | .github/workflows/vfs-guest-file-exec.yml | queued |
| 50272074185 | Validate ordinary HIA fault publication | .github/workflows/native-hia-fault-publish.yml | queued |
| 50272075232 | Compile inactive shared HIA VM coordinator | .github/workflows/native-hia-shared-vm-build.yml | queued |
| 50272074175 | Native HIA supervisor user-copy and VFS composition | .github/workflows/native-usercopy.yml | in_progress |
| 50272074326 | Native HIA exit publication | .github/workflows/native-hia-exit-publish.yml | queued |
| 50272075142 | Native HIA full SHA-256 digest | .github/workflows/native-hia-sha256-digest.yml | queued |
| 50272074494 | Native VFS scalar syscall coordination | .github/workflows/native-vfs-scalar-syscalls.yml | queued |
| 50272074709 | Native HIA wait results against fixed Linux records | .github/workflows/native-hia-task-terminal-wait-linux-reference.yml | queued |
| 50272075082 | Native HIA HMAC-SHA256 | .github/workflows/native-hia-hmac-sha256.yml | queued |
| 50272075201 | Qualify HIA shared heap and anonymous user-copy plans | .github/workflows/native-hia-shared-usercopy-plan.yml | queued |
| 50272074959 | Native HIA fatal-stop ownership runtime | .github/workflows/native-disk-init-stop-start.yml | queued |
| 50272075126 | Validate kernel-TLS producer and normal HIA SET commits | .github/workflows/native-x86-tls-set-commit-normal.yml | queued |
| 50272075077 | Validate ordinary HIA FS and GS plans | .github/workflows/native-hia-arch-prctl-plan.yml | queued |
| 50272075066 | Qualified native HIA RF-preserving kernel IRQ | .github/workflows/native-kernel-rf-irq.yml | queued |
| 50272074143 | Native VFS dup2 and dup3 adapter | .github/workflows/native-vfs-replace-syscalls.yml | queued |
| 50272074861 | Native HIA privileged boot coordinators | .github/workflows/native-hia-privileged-coordinators.yml | queued |
| 50272075172 | Native HIA immutable openat request packets | .github/workflows/native-vfs-open-packet.yml | queued |
| 50272074399 | Native HIA private exec FD transaction plan | .github/workflows/native-hia-exec-fd-plan.yml | queued |
| 50272075265 | Native HIA SHA-256 compression | .github/workflows/native-hia-sha256.yml | queued |
| 50272074741 | Native HIA static disjoint sibling views | .github/workflows/native-hia-static-disjoint-views.yml | queued |
| 50272074840 | Native HIA execution-pin read and write syscalls | .github/workflows/native-vfs-exec-io-syscalls.yml | queued |
| 50272075176 | Native HIA legacy virtio block IO | .github/workflows/native-virtio-blk-legacy.yml | queued |
| 50272074757 | Validate native HIA NONBLOCK owner | .github/workflows/native-hia-nonblock-host.yml | queued |
| 50272074949 | Native raw SYSCALL in canonical VFS guests | .github/workflows/native-vfs-syscall-capture.yml | queued |
| 50272074912 | Qualify native HIA heap staging and shared ownership | .github/workflows/native-hia-brk-components.yml | queued |
| 50272075171 | Native HIA owned TLS SET composition | .github/workflows/native-disk-init-tls-set.yml | queued |
| 50272074691 | HIA kernel foundation | .github/workflows/verify.yml | queued |
| 50272074208 | Native common VFS positional-v2 and FIONREAD | .github/workflows/native-linux-vfs-preadv2.yml | queued |
| 50272074719 | Native HIA anonymous-init caller profile | .github/workflows/native-hia-anoncall.yml | queued |
| 50272074845 | Native HIA cross-object execution-pin IO | .github/workflows/native-vfs-linked-io.yml | queued |
| 50272074328 | Native HIA checked subviews | .github/workflows/native-hia-checked-subviews.yml | queued |
| 50272074777 | Native HIA unified VFS descriptor replacement | .github/workflows/native-vfs-unified-replace.yml | queued |
| 50272074465 | Validate native HIA typed kernel buffers | .github/workflows/native-hia-kernel-buffer.yml | queued |
| 50272074730 | Validate native HIA visible segment reads | .github/workflows/native-hia-kernel-segments.yml | queued |
| 50272074257 | Native HIA canonical ftruncate and executable-pin syscalls | .github/workflows/native-vfs-truncate-syscalls.yml | queued |
| 50272074368 | Native HIA descriptor activation runtime | .github/workflows/native-disk-init-activation-start.yml | queued |
| 50272074890 | Native HIA unified VFS router and private staging | .github/workflows/native-vfs-unified-router.yml | queued |
| 50272074745 | Native HIA boot activation caller profile | .github/workflows/native-hia-bootcall.yml | queued |
| 50272075196 | Native HIA virtio FLUSH and clean restart | .github/workflows/native-virtio-blk-flush.yml | queued |
| 50272075120 | Native HIA callback observation | .github/workflows/native-hia-callback-observe.yml | queued |
| 50272075124 | Native HIA normal terminal-event and wait plan | .github/workflows/native-hia-task-terminal-wait.yml | queued |
| 50272074180 | Native HIA private executable image materialization | .github/workflows/native-hia-exec-image-plan.yml | queued |
| 50272074795 | Native HIA CPL3 external IRQ and SYSCALL coexistence | .github/workflows/native-irq-user.yml | queued |
| 50272074664 | Native HIA raw wait4 normalization and private plan | .github/workflows/native-hia-task-wait4-plan.yml | queued |
| 50272075131 | Validate ordinary HIA heap transaction plans | .github/workflows/native-hia-brk-plan.yml | queued |
| 50272075088 | Native HIA streaming SHA-256 | .github/workflows/native-hia-sha256-stream.yml | queued |
| 50272074637 | Native HIA compact borrowed-view profile | .github/workflows/native-hia-compact.yml | queued |
| 50272074344 | Native HIA common entry and linked IO composition | .github/workflows/native-linux-vfs-combo.yml | queued |
| 50272075218 | Native HIA repeated file execve and executable lifetime | .github/workflows/vfs-guest-file-reexec.yml | queued |
| 50272074913 | Native HIA callback completion runtime | .github/workflows/native-disk-init-callback-finish.yml | queued |
| 50272074871 | Native HIA writable and readonly virtio block IO | .github/workflows/native-virtio-blk-access.yml | queued |
| 50272075074 | Native HIA execution-pin pread64 and pwrite64 syscalls | .github/workflows/native-vfs-exec-pio-syscalls.yml | queued |
| 50272074720 | Validate ordinary HIA callback completion | .github/workflows/native-hia-callback-finish.yml | queued |
| 50272075132 | Independent native IST1 fault-stack capacity | .github/workflows/native-disk-init-fault-stack.yml | queued |
| 50272074325 | Compile inactive shared HIA user-copy transfer | .github/workflows/native-hia-shared-usercopy-transfer.yml | queued |

## Source relationship and minimal-impact action

The complete bd4060f commit lists 67 changed paths, all under validation/. It describes separate runtime93/callback evidence and retained runtime91 custody. The normalized comparison bd4060f→4939 reports **diverged, 317 ahead / 6 behind**, merge base `5b0a9afad40d31c21de40469264761906fe77bf5`. Its 300 returned file rows are not claimed to be a complete tree diff. The main cohort is not this branch's activation and has no demonstrated supersession by this chain.

The 71-run queued snapshot contains only the required boot101 run on codex/hia-shared-vm-8180. **No cancellation target is supported by the current evidence.** No restart, cancellation, new workflow, schedule, subject, or ref update was performed.

## Evidence format

Every API original is the complete returned JSON content string, unchanged with no added newline. Comparison is explicitly the complete tool-normalized result. All workflow sources were read at their exact run heads. Unsupported endpoint errors are preserved as connector allowlist rejections, not GitHub responses. HTTP headers, quota/admin data and running-process heartbeats are unavailable.
