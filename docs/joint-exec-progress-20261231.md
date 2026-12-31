# Joint private exec progress and whole-Linux obligations

The first-exec work now has a 24-object compiled graph, complete source-data admission evidence and an independently decoded stack bound. Separate current-MM ownership, copy planning, transfer metadata and old-image retirement modules are present. Pending-current-MM and full-u64 callback candidates have additional observed results. Physical publication, translation retirement, live-state commitment and userspace return still need one admitted terminal.

The immutable sources and evidence are bound in the [machine-readable record](../validation/joint-exec-progress-20261231.json). The target remains the entire pinned Linux source and behavior.

## Completed evidence

| Component | Actual completed result | Evidence |
| --- | --- | --- |
| Admission build | 24 objects; 48 original compiler calls; 31 rel32 bindings; 32 exports; complete 1,391-member capsule restored | [Build](../validation/exec-joint-path-admit-static-v1-20261231/build-v2/summary.json) |
| Admission stack | Raw 35,360 bytes; original policy requires 110,176 bytes; 19 controls; complete 17,328-member capsule restored | [Stack](../validation/exec-joint-path-admit-static-v1-20261231/stack-v1/summary.json) |
| Joined caller/admission | 19 fixed cases plus five weakening controls; 200 PMM interpretations; 12 bound and 12 live gates; complete 295-member capsule restored | [Data](../validation/exec-joint-path-admit-v1-20261231/completed-source-data/summary.json) |
| Current-MM owner/planner | Nine tests; 75 HIA calls; three final compiles; zero unresolved relocatable symbols; complete 1,318-member capsule | [MM](../validation/current-mm-consumer-source-static-20261231/summary.json) |
| Retirement plan | 21 fixed cases plus three controls; 19 actual owner calls; two identical compiles; complete 658-member capsule | [Plan](../validation/exec-old-mm-retire-plan-v1-20261231/summary.json) |
| Retirement consumer | 27 fixed cases plus four controls; 24 actual producer/owner calls; all 36,864 plan bytes compared; closed three-object graph; complete 757-member capsule | [Consumer](../validation/exec-old-mm-retire-validate-v1-20261231/summary.json) |
| Current-MM transfer metadata | Ten tests; 126 metadata and 14 planner calls; two final compiles; closed relocatable graph; complete 3,481-member capsule | [Transfer](../validation/current-mm-usercopy-transfer-source-static-20261231/summary.json) |

These are separate scopes. Their counts and stack bounds cannot be added into whole-system acceptance. The stack proof excludes later MM, retirement, callback and terminal additions: 65,536 bytes has insufficient margin, while 262,144 meets the original policy. No configured stack changed.

Source-data interpretation uses owned byte buffers. Privileged pathname prepare remains an explicit synthetic current-root packet boundary. Transfer predicates read registered immutable arrays without invoking the physical copier or x86 operations. Retirement planning/validation release no physical frame and establish no terminal authority.

## Partially retained and interrupted observations

The pending constructor produced two identical 13,168-byte objects; its [complete compiler streams](../validation/current-mm-pending-v1-20261231/compiler-checkpoint/compile-01/report.json) are durable. The same-allocation smoke actually completed the full bound gate and current-MM owner with 17,856,425 instructions, no helper resets, no PMM calls and no live context/lease writes. Its [report and observed process records](../validation/current-mm-pending-v1-20261231/observed-data-checkpoint/README.md) are saved. Approximately 15 MB of original buffers/traces and the full ABI-reader stdout were not recovered after the reset. The once-started 35-case suite remains UNKNOWN.

The [full-width callback](native-disk-init-callback-dispatch-fullwidth-v1.md) compares the entire bridge-control u64. Exact zero reaches finish, exact 16 retains process-exit control, and other nonzero values return intact. Two original successful compiles and full ABI inspection produced identical 2,480-byte objects. Those raw compiler files were not recovered; retained tool observations include the earlier observer failure and its precise correction. Its new independent [owned-buffer attempt](../validation/callback-dispatch-fullwidth-v1-20261231/data/remote-readback.json) passed 48 fixed cases, five weakening controls and four original-width witnesses: 57 executions and 21 complete original finish interpretations. All 607 members, 540 files and 876,547 payload bytes were restored and checked. That new data capsule does not recover the old compiler files.

The original 109-case context suite, old 17-control graph launch and first 24-object build retain their unknown results. The failed shared-20M admission attempt and interrupted first complete attempt remain distinct from successful bounded-composition v2. A later success never replaces an earlier missing result.

The [terminal-table source candidate](disk-init-exec-terminal-tables-v1.md) now reserves work[81984,98368), calls the original pending provider and derives the empty anonymous parent from admitted generation/configuration. The author and exact source check completed successfully; compilation and owned-buffer validation are still pending at this checkpoint. Live context, original shadow and packet remain untouched.

## Terminal dependencies

The [source review](first-exec-terminal-source-review-v1.md) fixes the remaining contracts.

1. Complete pending/current-MM evidence and bind the actual admission return, current roots and eight-frame lease. A report, saved zero or copied lease cannot establish ownership.
2. Apply old-image and all old-anonymous retirements to private PMM metadata. Phase1 requires old six + old anonymous + new eight; phase2 requires current anonymous + current eight. Intermediate releases satisfy neither complete owner set. Validate the final empty book and committed record together.
3. Derive terminal tables from the actual joint shadow and authenticated anonymous configuration. Transfer requires the generation-selected anonymous PT parent with flags7 even when empty. Original shadow PD[1]=0 cannot satisfy it unchanged.
4. Keep user RAX, bridge control and captured-frame pointer distinct. Explicit errno delivery must precede a normal callback return; admission zero is not terminal success.
5. Define exact privileged terminal signatures/effects/provider bindings. An ordinary import cannot admit a renamed privileged caller.
6. Maintain exclusion across live topology/shared-alias checks, actual handoff, six data/two table frame materialization, parent publication, translation retirement and official PMM/MM/context commitment.
7. Own every post-handoff failure. Lease phase2 is handoff; MM phase2 is committed ownership. Original abort refuses after handoff, so resetting phases or restoring old PMM snapshots is invalid.
8. Publish only admitted MM fields and non-MM context fragments [70112,70880), [79112,79136), [119040,119104). Packet after-context predates allocation; copying all of it loses the live reservation. Install the validated actual 160-byte frame last.
9. Route post-exec mmap/mprotect/munmap through current-MM contracts, establish repeated exec, and qualify the final synchronous/asynchronous graph and actual execve.

MM generation at context8208 differs from exec_epoch at79112. The old anonymous coordinator uses 4,640 state bytes; the new owner uses 8,192. Renaming cannot reconcile these layouts.

These new exec increments execute zero generated subjects/guests or hardware publications. Existing runtime105 qualification/default adoption is separate from this terminal.

## Whole-Linux scope

The [complete coverage ledger](../compatibility/coverage.json) targets Linux 7.3.4 at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

| Inventory | IN_PROGRESS | NOT_IMPLEMENTED | Total |
| --- | ---: | ---: | ---: |
| Whole-system gates | 14 | 3 | 17 |
| x86 syscall rows | 42 | 380 | 422 |
| Source-family obligations | 9 | 650 | 659 |

These are obligation statuses, not completion percentages. Both inventory_complete and full_rewrite_complete remain false. Existing atomic-bitops progress in concurrency and arch/x86 is preserved. This refresh changes no obligation status or acceptance condition.

Upstream acceptance suites, unmodified workloads and final HIA closure remain NOT_IMPLEMENTED. The fourteen partial gates still require full inventory, target purity, machine semantics, reproducible builds, all platforms, memory management, scheduling, user ABI, filesystems, storage, networking, drivers, isolation and concurrency. Evaluated configurations, every architecture ABI, generated UAPI and resolved driver obligations remain in scope.

The ledger appends one checkpoint and updates its snapshot. Every prior byte outside those edits is preserved, including large integer literals; the complete ledger is not reserialized through floating-point numbers.

## Original runtime105 workflow observation

The already-started run52941398550, head4d96349d8f474e5cf592bfe213e6671f5e93d2e0, job163908258226 is observed with completed successful build, 24-case execution/replay, actual bare Make adoption, binding, packing and upload steps. The failure-diagnostics step is skipped. These are original workflow service observations; no workflow was relaunched for this record. Final artifact byte/mode readback is recorded separately when completed. The earlier checkpoint artifact18334253032 is not the final archive, and service success is not a substitute for reading its bytes.
