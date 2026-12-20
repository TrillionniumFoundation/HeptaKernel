# Ordinary owned-buffer wait4 host qualification

This entry defines six independent commands for the ordinary wait4 staged-consumption component. Acceptance requires complete observed native reports and saved histories. The entry source has no native execution result and does not qualify the default Linux wait4 syscall.

The component owns complete, disjoint 64-, 128- and 640-byte buffers. Public result occupies work[0,128); private scratch occupies the remaining 512 bytes. It calls the original raw planner and normal-event consumer, compares their full u64 returns and publishes only after both succeed. Component semantics remain in native-task-wait4-normal-step.md and the fixed ABI.

## Frozen identities

The source SHA256 is fbaa919f58f8082b17c2be0478920ba78f453b999b1a4ebf7af1e7ddc949694c; ABI SHA256 is 4c2499ab7df7661c32d7d1134508c8868baca785e45609bade495592169d0cdb. The source gate also binds complete author and component-document bytes.

The unchanged revision3 host is blob c1f43a0f33f8740e16d540b031f28118cd943f9c, 63,826 bytes, SHA256 06cc7245f731fde3720b02281bea130021795d8c8a77829fbf3d3208cb9fc535.

The selected builder is candidate blob 7c4e4e9e19366f1786f60b4e34ed766f53564476, 30,008 bytes, SHA256 88ed480263515c72a4d95107ebdfc8280e3b80679d4276b0b6a56fc3e9fb70da. At entry design time it was isolated and unpublished: planned_builder_origin records published_origin_commit=null. No published origin commit is invented. The selected builder was subsequently published in commit `0f21cb374a799f252c4c5620abea6d465065945d`, together with the matching source-only CI controller pin. The historical planned_builder_origin remains unchanged; an actual run separately verifies its current checkout HEAD against GITHUB_SHA and every checked-out blob.

The candidate preserves build, verification, CLI, policy and pin ASTs. Its bounded 256-entry cache maps newly read full Python bytes to immutable import-name tuples. It caches no paths, existence, source verdicts or AST. Planner/owner source_paths guards remain freshly parsed. Host verification rereads complete current/saved inputs and reparses the two critical scripts. The executed finite source-only fixture observed 189 dependencies and 56 tools paths. Those are observations of that hydrated fixture, not fixed counts for a later complete checkout. CI freshly discovers the full closure, records its actual counts and checks every Git/input identity without trimming or forcing a fixture size.

## Six independent Make targets

Add only this line to the existing Makefile:

    include tools/task_wait4_normal_step.mk

Each target also works directly with -f tools/task_wait4_normal_step.mk. Targets have no inter-target prerequisites and invoke no implicit bootstrap, host execution or saved replay.

| Target | Actual API |
| --- | --- |
| check-task-wait4-normal-step-source | author --check SOURCE |
| prepare-task-wait4-normal-step | host --prepare-only --output DIR |
| build-task-wait4-normal-step-native | builder --core-compiler FILE --disjoint-compiler-dir DIR --output DIR |
| verify-task-wait4-normal-step-native | builder --verify-only REPORT |
| test-task-wait4-normal-step | host --native-report REPORT --output DIR |
| verify-task-wait4-normal-step-saved | host --verify-only REPORT |

Run stages separately:

    make -f tools/task_wait4_normal_step.mk check-task-wait4-normal-step-source
    make -f tools/task_wait4_normal_step.mk prepare-task-wait4-normal-step
    make -f tools/task_wait4_normal_step.mk build-task-wait4-normal-step-native
    make -f tools/task_wait4_normal_step.mk verify-task-wait4-normal-step-native
    make -f tools/task_wait4_normal_step.mk test-task-wait4-normal-step
    make -f tools/task_wait4_normal_step.mk verify-task-wait4-normal-step-saved

All variables begin TASK_WAIT4_NORMAL_STEP_:

| Suffix | Default |
| --- | --- |
| PYTHON | python3.12 |
| CORE_COMPILER | build/core-compiler/native-compiler |
| DISJOINT_COMPILER_DIR | build/link-disjoint-compiler |
| PREPARED_OUTPUT | build/task-wait4-normal-step-prepared |
| NATIVE_OUTPUT | build/task-wait4-normal-step-native |
| NATIVE_REPORT | native output/report.json |
| HOST_OUTPUT | build/task-wait4-normal-step-host |
| HOST_REPORT | host output/report.json |

Every argument is individually quoted, including paths with spaces. Python uses -I -S -B and assertions. Fresh-output modes require a new directory. Verify-only modes reject execution arguments and preserve report identity. Saved verification uses original absolute paths; moving artifacts does not authorize rewriting reports.

## Native and compiler acceptance

Acceptance requires an actually measured three-object graph in caller/planner/owner order: two complete provider objects and one new caller. It checks 10 ABI records [3,2,5], three external relocations, capacity 24, seven exports, prelink code 0, seals 15 and 256 output bytes.

All three complete texts are compared after adjusting only the three declared rel32 slots. All exports, objects, loaded-text hashes, gate inputs/outputs and complete metadata are bound. Metadata must be exactly 3,296 bytes, alignment 8, complete-section concatenation in role order with zero padding.

All seven complete export graphs must satisfy:

    required_stack_bytes = 3 * (export_stack_bytes + 8) + 4096
    0 < required_stack_bytes <= 65536

Actual bounds, critical chains and decoder identity come from observed artifacts. Both caller and maximum-export bounds are retained. This standalone bound does not prove a full syscall/runtime stack.

The original build completes three two-generation component-source pairs, six source compiler invocations. The 12 controlled graphs add 15 changed-object pairs and 30 source compiler invocations. Both generated objects and stderr files are preserved per pair. These counts exclude bootstrap, admission and linking. Failed pairs may leave additional raw attempts, and unfinished graph reports are retained independently of completed-parent counters.

## Campaign and complete saved evidence

The host retains 13 libraries: original plus 12 controlled graphs. The 888 actual outer entries must comprise 861 original baseline observations, 18 provider witnesses and nine rejected caller controls. Direct provider entries remain zero; internal provider call count is not claimed.

Each of planner-high-status, consumer-high-status and consumer-einval has six witnesses. Twelve prove private consumption followed by refusal; six planner-high witnesses do not reach the consumer. Caller controls cover both full-u64 gates, early publication, presence/result mapping, full epoch, stale event epoch, READY final value and live commit.

The complete observed history requires 171 retained-root reuses, 21 request refreshes and 2,493 unique allocations. It archives 824,067 payload bytes per side, 1,648,134 before/after payload bytes, 340,992 guard bytes per side and 909,312 before/after private bytes. These are acceptance conditions, not execution credit from the source plan.

READY ordering stays SYNTHETIC_SOURCE_ONLY. The ready-wrong-value native control changes a final value; it is not an intermediate-store-order probe with identical final bytes.

Each entry appends ATTEMPT, RETURN, RAW and VERIFIED journal stages. Full raw roots are saved before comparison assertions, including all guarded before/after bytes, refresh-before data, allocation identities, addresses and ranges. A complete campaign has 888 raw records and exactly 3,552 journal rows.

Loaded complete text and current/saved sources are verified before and after each call. Final entry_source_checks is 1776. entry_current_source_ast_parses=3552 covers the host's two critical parses per check; transitive dependency parse count remains unmeasured. The candidate's extra provider guards are not folded into that differently scoped field.

The original full saved verifier checks all sources/tools/objects, graph/stack/admission evidence, journal stages, raw hashes, guards, private data, continuity and counters, rejecting extra or missing rows. It adds zero compiler/component calls. CI requires complete_readback == observations and verifies the same original report again.

## Failure prefixes

The host writes counters.json before report.json. The finalizer copies counters first, then the possibly older report, preserving raw bytes, identities and stable-copy receipts. It labels counts LAST_PERSISTED_PREFIX_ONLY and leaves actual_execution_total_known=false.

Missing or malformed counters are unknown, including when a report shows zero or PASS. A timeout can leave later actual execution unrecorded. There is no automatic retry, reset, report rewrite or inferred total.

Prefix checks enforce non-bool integer types; verified <= raw <= returns <= attempts; serial progress; category totals/caps; source-check progression; states; and last-case shape. Failure may retain one extra pre-attempt source check because run() increments it before ATTEMPT journaling. Successful acceptance is stricter: exact final counts and last case must agree with the current PASS report, complete saved replay and both raw snapshots. A coherent prefix alone cannot pass.

Commands preserve text, STARTED marker, stdout, stderr and exit under noclobber. Always finalization and upload retain incomplete graph reports, compiler outputs, gzip trace, journal and counters. Runner loss or global cancellation may prevent collection; absent receipts remain unknown.

## Restricted CI and planned budget

Push is restricted to codex/hia-task-wait-observe-284970-candidate97 and this workflow's own path. workflow_dispatch has the same repository and owner-ref guard. No pull-request, main, router or default-syscall trigger is included. Manual availability still depends on GitHub default-branch workflow registration; this entry does not modify main.

The job uses ubuntu-24.04, an ubuntu:24.04 container, explicit Python 3.12, read-only contents permission and per-ref concurrency with cancel-in-progress=false. This protects a running run from automatic cancellation by a newer request; a later request in the same group can still replace a pending run. There is no runner context in job env. Checkout/upload actions have full commit pins.

Original Hepta Core f33d8da316de8fdf27b504371f1a5310997ff548 and kernel 565ee9bb13c06e6aaf748611747617379b76c4c2 inputs, bootstrap scripts and lock checks remain unchanged. Python, gcc, ld, objdump, make, timeout, git and bash identities are captured and rechecked.

The job cap is 360 minutes. Declared step caps total 339 minutes, leaving 21 minutes for remaining job overhead. Managed commands use TERM timeouts and a 30-second KILL allowance inside each step:

| Stage | Command cap | Step cap |
| --- | ---: | ---: |
| Source binding | 300 s | 6 min |
| Author | 60 s | 2 min |
| Prepare | 600 s | 11 min |
| Core / kernel bootstrap, each | 900 s | 16 min |
| Disjoint bootstrap | 1,800 s | 31 min |
| Native build | 1,200 s | 21 min |
| Native report verification | 300 s | 6 min |
| Host and controlled graphs | 9,000 s | 151 min |
| Saved verification | 1,800 s | 31 min |
| Final observation | 180 s | 4 min |
| Acceptance | 900 s | 16 min |

Install, three checkouts, safe-directory setup, support materialization and upload make up the other step caps. These are planned limits. Actual local run141 loaded the complete selected builder and host, prepared the 189-source model once in 0.740384755 seconds and completed three full current/saved checks in 0.345348936, 0.502265447 and 0.363908150 seconds. It retained the original denial hook and fresh critical AST checks without open/compile event counters. This explicitly identified candidate-overlay run and its root readback support one bounded initial native attempt. They are not GitHub CI results or an upper bound on the native campaign. Representative source-CI observations and a complete native run remain independently pending. The original 9,000-second host cap and 360-minute job limit are unchanged. Complete original evidence is retained in [source-discovery01](../validation/task-wait4-normal-step-20261217/source-discovery01/result-summary.json).

Artifacts retain toolchain outputs, all source copies, command receipts, prepared/native/host/acceptance directories and exact source/entry files. Names include source SHA, run ID and run attempt. Retention is seven days; longer-lived evidence needs separate archival.

## Linux scope

Runtime/default wait4/default waitid/x32 qualification remains false. This entry adds no syscall wiring, child reaping, rusage, user copyout, task/UID authentication, process-group/pidfd behavior, scheduling, SMP protocol, privilege transition, hard-fault rollback or guest execution. Previously stopped usercopy/exec work remains separate. Full Linux acceptance remains HOLD.
