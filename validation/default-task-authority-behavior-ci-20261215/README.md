# Default-task authority ordinary behavior — observed CI

This directory preserves original successful run [49452322050](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49452322050), job [152228562137](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49452322050/job/152228562137), attempt 1, at source `0a90f8f732f9c31664ccee02666a42eff98ba4c2` and tree `eed71314e7f99829af359e6f15d1fa98e78f250d`. The job ran 2026-12-15T03:06:43Z–2026-12-15T03:08:29Z; every reported step succeeded.

## Actual result

The original three-object component completed **7,827 attempted and normally returned entries**, with **2,592 uses of retained root allocations**. Complete journal replay covered **14,538 allocation ranges**, **38,096,718 payload bytes** and **4,385,280 guard bytes**. Roots retained their actual addresses without host resets. This includes 64 complete allocation histories, 82 fully allocated shape cases, 304 checks of all 152 non-RAX bytes and 16 full-u32 bridge cases.

| Entry | Actual normal returns |
|---|---:|
| init | 2,250 |
| capture | 1,032 |
| dispatch | 759 |
| cleanup_finish | 891 |
| wake | 728 |
| selected_frame | 1,806 |
| legacy_finish | 361 |
| Total | 7,827 |

The same-source job reproduced five unchanged released producers and performed six component object compilations. The ordinary graph remains 3 objects / 16 ABI records / 4 relocations / capacity 24, preserving both complete provider objects and all 12 exports. One actual ordinary prelink gate call is recorded separately from the 7,827 subject entries; producer qualification activity is not added to the component count. The whole loaded text is 124,325 bytes, SHA256 `41d258a3bb263994ce1a8b5858e7288daf9b25b78b5101dfa722659ace075879`.

The complete standalone export graph has its maximum at `native_default_task_dispatch`: C=16,584 and 3×(8+C)+4,096=53,872≤65,536. This is a standalone component bound, not the future whole-image four-stack proof.

## Preserved evidence

`job.log` is the exact decoded job-log API body, including its initial BOM: 373,872 bytes, SHA256 `3136f2b74ebbcee80944899e3c941f167732e4ed92c40edb9e6c17f565adc5d2`. `compile-receipt.json` and `behavior-receipt.json` preserve the unique printed marker payloads without JSON reserialization. Exact log line locations and byte identities are in `receipt-origins.json`. Printed host/prepared reports and the native summary are likewise retained as exact printed JSON lines; the artifact's pretty report files have distinct identities recorded by the receipts.

CI strictly reread 177 native / 182 host source inputs and 3,462 output files / 121,333,907 bytes. This evidence collector independently fetched and hashed all 182 source files, totaling 2,921,896 bytes, against the original host/prepared rows and exact Git tree blobs. See `source-input-bindings.json`.

The uploaded artifact is **16839576586**, **23,216,472 bytes**, SHA256 `dc550e11dc38ad368f90ae2caedbadd6d5eb2d9a3f669561b3dca28c6dbe890f`. API metadata and the original upload log agree. It retains producer outputs, original objects/library, command stdout/stderr, prepared seed/inventory, complete guarded roots and attempt/return journals, replays, source snapshots and output inventories. This collector did not download the ZIP again and does not claim a second member-level ZIP verification.

## Qualification boundary

This is ordinary allocated-buffer host component qualification. Hardware and cleanup records are supplied data; selected-frame scalar results are not dereferenced. Model provider-path counts remain model attribution, not independently instrumented import counts. A bridge18 refusal followed by a controlled bridge16 record does not authorize cleanup or wake retries: both retry-safety flags remain false, and a future hardware caller must fail-stop after either failure.

This run reports **0 guest executions, 0 privileged bridge calls, 0 hardware observations, 0 actual task terminations, 0 actual wait syscalls, 0 user copyouts and 0 scheduler blocks/wakes**. No deliberate fault, protected-memory, invalid-pointer or modified-machine-code probe is introduced. Default exit/wait4, fork, resource reclamation, whole-image stack and authenticated hardware ownership remain unqualified; `runtime_qualified=false`, `full_linux_acceptance=HOLD`. Historical 3d70 compile-only evidence retains its own source identity. Evidence collection adds 0 subject/guest executions and moves no refs.
