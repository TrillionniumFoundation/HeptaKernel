# Main-based normal task-pair candidate: fresh CI PASS

The unchanged full normal matrix passed at source [1fd8f69d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1fd8f69dc370c32ec4b708030534e596ad240916) on `codex/hia-task-pair-main-20261215`: [run 49440432569](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49440432569), [job 152188176167](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49440432569/job/152188176167). Every job step completed successfully, including source-state checks, complete observation replay and artifact upload. The API final update is 2026-12-15T01:45:27Z.

This is a new execution of the **main-based candidate**, not a run at the main ref. Its seventeen directly checked source files are byte-for-byte identical to the prior c57 fixture package; their 355,052 bytes and Git blob hashes were independently reread. The prior c57 result keeps its original identity and is not added to the following counts.

## Actual observed normal matrix

The eight fixed cases ran on both PC and Q35: wait before versus after child exit, ANY versus exact child PID, and normal exit 60 versus exit_group 231 in the one-thread-per-task scope. No case filter was applied.

| Quantity from this receipt | Actual value |
| --- | ---: |
| Fresh guest boots | 16 |
| HIA owner entries | 120 |
| Initialization / PIT / syscall entries | 16 / 16 / 88 |
| Completed syscall returns | 56 |
| Complete trace rows | 104 |
| Restored blocked parent continuations | 8 |
| Terminated child instruction streams | 16 |
| Complete trace bytes compared | 2,850,816 |
| Final authority bytes compared | 20,480 |
| Parent and child bytes compared | 393,216 |
| Fixed mapped status-copyout bytes | 64 |

The runner checked protected current identity, actual captured frames and restored parent continuations. Task resources remain retained and no slot is reused. The child's post-exit instruction stream does not resume. This grants the receipt's **bounded task-pair runtime qualification** only: default wait4, fork, reclamation, general scheduling, general usercopy and full Linux acceptance remain unqualified.

Original imports in the bound call flow are raw wait **56**, terminal plan **56**, terminal consume **48**, and terminal publish **16**. There are no independent provider-entry counters. Eight pure preparation models contain 60 modeled entries; these are not native calls. Complete replay rereads the original 120 entries with zero new calls or guests. The two paused emulator portability initializations count as zero guest boots.

This run records zero deliberate faults, observed kernel/user exceptions, protected-memory probes, modified-machine-code executions, privileged host executions and native host subject entries. Pure TR/persistence/RF data checks remain separate from native execution: 4 accepted / 33 refused TR text cases, 4 accepted / 4 refused byte-persistence cases, and 23 complete-frame model cases.

## Exact objects and all eight full-image stack receipts

The ordinary graph remains **3 objects / 12 records / 4 relocations / capacity 24**, with six deterministic object compiles and both original provider objects preserved. Each whole image has **19 native objects**. Image construction reused the three complete ordinary objects and performed 32 core compiles. The actual source inventories are **175 native / 203 image / 208 observation** inputs.

Every one of the eight final linked images was separately remeasured under the unchanged `3 * maximum + 4096` policy. All eight measured the following values; their separate receipts remain in `printed-normal-receipt.json`.

| Stack | Full-image maximum | Required bytes | Reservation | Margin |
| --- | ---: | ---: | ---: | ---: |
| boot | 7,536 | 26,704 | 65,536 | 38,832 |
| fault | 96 | 4,384 | 16,384 | 12,000 |
| irq | 11,328 | 38,080 | 262,144 | 224,064 |
| syscall | 18,288 | 58,960 | 262,144 | 203,184 |

The fault stack is a static bound, with no deliberate fault executed. The separate standalone ordinary component requires **58,480** bytes and is not substituted for these complete-image proofs. This evidence writer independently recalculated all 32 stack formulas and margins from the printed receipts.

## Immutable evidence

The complete decoded API log is preserved as `job.log` without normalization: **217,410 bytes**, SHA256 `8624d0949c14e6f48c1b87a0af7fd05ca793bb312b25cd4c4d85af06bb734a3e`. The exact final JSON payload line and its original newline are **9,197 bytes**, SHA256 `d5da6ae081c27297245fed8f38a396c127ecae1e3432b00d771e68986ddd8265`. All 25 printed JSON objects are indexed; complete selected preparation, compiler, model, component, image and final receipts are retained separately.

The runner uploaded **4,440 files** as [artifact 16833965295](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49440432569/artifacts/16833965295): **75,355,534 bytes**, SHA256 `46438d5c344007295b52cfd56e87da445d6bb9dee4c8959b42bf85e457f035d3`. The Actions API and exact upload log agree. It contains the recorded compiler trees, objects, images, source snapshots, raw guest observations, replay inputs and qualified QEMU runtime. This packaging step did **not** download or unpack that ZIP; its identity is API/upload-log evidence, not an independent whole-ZIP readback.

The fixed QEMU executable is **28,994,112 bytes**, SHA256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`. Its newly retained runtime archive is **24,983,742 bytes**, SHA256 `1f5c11be7d484722672e24811df86f323a744d21f82e40df889b0fcfbe3ead7a`, independently attributed to this run's final receipt.

The source commit/API metadata, job/artifact projections, all printed counts, seventeen complete-source identities and full replay summary accompany the raw log. No repository programs, compilers, subjects or guests were executed while constructing this evidence commit.

## Integration boundary

At retrieval, the only push workflow returned for this exact head was this successful normal task-pair run, consistent with the [separate 280-workflow trigger audit](https://github.com/TrillionniumFoundation/HeptaKernel/commit/71eade4297852c7e4fdec041f597dfd180c4f290). That audit still finds a much wider execution scope for a future main push. This normal candidate PASS does not authorize changing or skipping the old main gates, and does not transform main into a normal-only workflow set.

Default runtime87 and the separate unfinished runtime98 campaign keep their original qualifications. No historical failure, old c57 result or source identity is relabeled. Full Linux acceptance remains **HOLD**.
