# Normal CPL3 task-pair matrix: observed PASS

The complete normal PC/Q35 matrix passed at source [c57f751c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c57f751c6952120d2e9f5f86ba6ff16d7e4659ba), [run 49436079708](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49436079708), [job 152173279243](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49436079708/job/152173279243). The API final update is 2026-12-15T01:15:50Z. All job steps, including exact source-state checks, full observation replay and complete artifact upload, succeeded.

This establishes **bounded task-pair runtime qualification** for the isolated fixture. It does not establish default wait4, fork, resource reclamation, slot reuse, a general scheduler or general usercopy. The main runtime and full Linux acceptance remain separate gates.

## Actual normal execution

Eight source-bound cases ran on both PC and Q35, with no filter. They cover wait before versus after the child exit, ANY versus exact-child PID, and normal exit 60 versus exit_group 231 within the declared one-thread-per-task scope.

| Observed quantity | Actual count |
| --- | ---: |
| Fresh guest boots | 16 |
| HIA owner entries | 120 |
| Initialization / real PIT / syscall entries | 16 / 16 / 88 |
| Completed syscall returns | 56 |
| Complete trace rows | 104 |
| Blocked parent continuations restored | 8 |
| Child instruction streams terminated | 16 |
| Complete trace bytes compared | 2,850,816 |
| Final authority bytes compared | 20,480 |
| Parent and child bytes compared | 393,216 |
| Fixed mapped status-copyout bytes | 64 |

Protected current identity, real captured frames and restored continuations were checked against the actual hardware observations. Each task's resources remain retained; no task slot is reused. The child's normal post-exit instruction stream does not resume. This is physical control-flow evidence within the fixture, not a claim that physical resources have been reclaimed.

The original imported call-flow counts are raw wait 56, terminal plan 56, terminal consume 48 and terminal publish 16. These are attributed through the bound original control flow; there are no independent provider-entry counters. Pure preparation uses eight models and 60 modeled entries, which are not added to the 120 actual entries. The subsequent full observation replay checks the original 120 entries and adds zero new calls or boots.

There were zero deliberate faults, observed kernel/user exceptions, protected-memory probes, modified-machine-code executions, privileged host executions or native host subject entries. Two emulator portability checks ran with CPUs paused and count as zero guest boots.

## Complete objects, producers and stack proofs

The original ordinary graph remained three objects, 12 records and four relocations under capacity 24. The full image contains 19 native objects. The ordinary build performed six deterministic compiles, preserving both original provider objects; image construction reused all three complete ordinary objects and performed 32 core compiles. The source inventories remain 175 native, 203 image and 208 observation inputs.

Every one of the eight complete linked images was remeasured under the unchanged `3 * maximum + 4096` policy:

| Stack | Full-image maximum | Required bytes | Fixed reservation | Remaining margin |
| --- | ---: | ---: | ---: | ---: |
| Boot | 7,536 | 26,704 | 65,536 | 38,832 |
| Fault | 96 | 4,384 | 16,384 | 12,000 |
| Syscall | 18,288 | 58,960 | 262,144 | 203,184 |
| IRQ | 11,328 | 38,080 | 262,144 | 224,064 |

The fault figure is a static bound; no deliberate fault was executed. The independent standalone ordinary component required 58,480 bytes, but that number was not substituted for the complete-image proofs.

The fixed QEMU 10.0.13 executable is 28,994,112 bytes with SHA256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`. Its full qualified runtime archive and source/tool identities are recorded in the original final receipt.

## Raw evidence and limits of this packaging step

`job.log` is the complete decoded API log, preserved without line-ending normalization: 217,403 UTF-8 bytes, SHA256 `655c421c3e77b15cf007ddd709eed62a879a8e8bd1aedf51d729a449e25371b5`. `printed-normal-receipt.json` is the exact 9,197-byte JSON payload line plus its original newline, SHA256 `d978100e4c9cc95a52f024285f7bff2b728b4322f96421b2147eed7f264ac342`. The other printed reports, raw run/commit API responses, structured jobs/artifact projections and 17 independently reread Git source identities accompany them.

The runner uploaded 4,440 files as [artifact 16831747585](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49436079708/artifacts/16831747585): 75,354,742 bytes, SHA256 `f4486839f7333ece5551530728b4cd9ad317333f02a1ecaf7915efe97ec21fee`. It includes the exact compilers, complete objects and images, all raw observations, models, source snapshots and qualified QEMU archive. API metadata and the actual upload log agree.

The evidence writer independently reread the full API log and 17 source blobs, checked every printed count and recomputed every eight-image stack formula. It did not independently download/unpack the 75 MB artifact. Full raw observation and source/output readback is credited to the recorded runner, not duplicated or invented by this evidence commit.

All earlier normal-run failures and the failed first read-only replay remain in the parent history. Their original guest/unknown-owner counts are not rewritten. The prior successful read-only replay is also retained separately; none of its retrospective counts are included in these 16 fresh boots.
