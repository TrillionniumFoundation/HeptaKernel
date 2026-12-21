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
| Timer interrupts | 4 | 308 | 308 |
| Loader retirement refusals | 4 | 0 | 0 |
| Completed total | **32** | **924** | **924** |

These four campaigns passed their full source/tool/runtime readbacks and bind
the same finalized report and complete ELF32 image. Timer execution observed
722 CPL3 interrupts and 36 additional idle interrupts. Loader refusal execution
contains six native retirement calls but no syscalls. The separate native host
campaign passed 1,125 dispatch calls. No runtime100 execution is carried over,
and no provisional running report receives completed execution credit.

## Completed static controls

| Campaign | Actual rejected controls |
| --- | ---: |
| Boot stack | 48 |
| Callback-finish binding | 62 |
| Exit-publish binding | 53 |
| Callback-observe binding | 44 |
| Syscall-start binding | 164 |
| Syscall-exit stack | 57 |
| Callback-finish stack | 19 |
| Fault stack | 40 |
| Loader-alias-start binding | 186 |
| Timer-activate binding | 308 |
| Callback-dispatch image binding | 22 |
| Activation-start binding | 81 |
| Paging-activate binding | 98 |
| Stop-start binding | 68 |
| Device-prepare binding | 18 |
| Completed total | **1,268** |

The boot-stack checks are included once in this total. Static controls are
not guest or native execution. The import-prepare campaign failed because its
image-consistency check still
hard-coded 100 objects after accepting the 101-object runtime. Its original
FAIL report and terminal exit code 1 are retained, with zero refusal-control
credit. A focused fix preserves the exact validated inventory and all four
unchanged bootcall dimensions; 117 synthetic traversal/accounting tests pass.
That repair still requires fresh native-image qualification.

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
