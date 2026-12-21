# Native callback-dispatch runtime101 checkpoint

Date: 2026-12-21.

This checkpoint binds the 101-object callback-dispatch image to native build
commit `095082562a9c4fc67e17f529573f89a807e31a37` and finalization/qualification
commit `da1cecae9398b35a11d873db47bac05c249797a9`. The qualification checkout is
frozen independently of subsequent main-branch tooling changes.

## Completed execution

| Actual guest campaign | PC/Q35 boots | Syscalls | Completed returns |
| --- | ---: | ---: | ---: |
| Normal media | 12 | 308 | 308 |
| Read-only media | 12 | 308 | 308 |
| Completed total | **24** | **616** | **616** |

Both campaigns passed full source/tool/runtime/disk readback and bind the
same finalized report and complete ELF32 image. The separate native host
campaign passed 1,125 dispatch calls. No runtime100 execution is carried over.
Timer and loader-retirement-refusal jobs are still running at this checkpoint;
their provisional on-disk reports receive no completed execution credit.

## Completed static controls

| Campaign | Actual rejected controls |
| --- | ---: |
| Boot stack | 48 |
| Callback-finish binding | 62 |
| Exit-publish binding | 53 |
| Syscall-exit stack | 57 |
| Callback-finish stack | 19 |
| Fault stack | 40 |
| Callback-dispatch image binding | 22 |
| Completed total | **301** |

The boot-stack checks are included once in this total. Static controls are
not guest or native execution. Remaining binding campaigns are recorded as
pending rather than assigned expected or predecessor counts.

## Build and entrypoint

Two full finalization readbacks plus an independent saved verification and
inventory passed: 101 native objects, 25 assembly CALL sites, 548 captured
inputs, both complete ELF images and 21,936 retained build artifacts. The
original temporary-file quota FAIL report is preserved. The separate
create-only finalized report remains BUILT and does not itself claim runtime
qualification. Stack capacities and their original margins are unchanged.

The later saved-report Make entrypoint in
`8c7e598b94e6de4c4be9d454bac9fb86965a0eda` passed 14 focused offline tests and
a 274-case, nine-suite regression run. It routes all 64 runtime consumers and
42 nested component lookups across 99 targets through the selected report,
requires full production verification, and does not weaken source identities
or fall back to rebuilding. These offline results are separate from the
frozen native-image campaigns; a current-source build remains outstanding.

## Evidence and remaining scope

[checkpoint.json](checkpoint.json) contains report sizes, SHA-256 identities,
retained host paths, process identities and exact observed counts. The complete
artifacts remain on `ai395`; this compact checkpoint is not a copy of the
38 MB runtime report or the complete artifact-manifest payload.

Aggregate runtime qualification remains incomplete and full Linux acceptance
remains HOLD. The whole-Linux ledger contains 17 gates (12 in progress,
5 not implemented), 422 syscall rows (40 in progress, 382 not implemented) and
347 families (3 in progress, 344 not implemented). Neither the complete
inventory nor the full rewrite is marked finished.
