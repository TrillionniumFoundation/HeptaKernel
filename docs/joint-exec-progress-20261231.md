# Joint private exec progress and whole-Linux obligations

The joint private exec path now owns six image frames and two shadow page-table frames in one allocation transition. Its caller, abort behavior, complete table construction, binding and live-context admission have separate source and compiler evidence. This record binds main checkpoint e545fd2dbf1dd3b6f7801a1e775a7ed5a0bcbfcb.

## Actual results

| Part | Recorded result | Retained evidence |
| --- | --- | --- |
| Private PD/PT construction | 99 fixed-source cases and five detected controls; two actual compiler calls; all 8192 output bytes checked | [Complete 626-member restored capsule](../validation/exec-shadow-tables-source-v1-20261231/summary.json) |
| Joint preparation/reservation caller | 48 fixed-source cases and two detected controls; 247 original PMM interpretations, nine refusal seams, seven actual shadow interpretations | [Complete original process streams](../validation/exec-joint-path-reserve-v1-20261231/stream-checkpoint/README.md); full host capsule pending |
| Joint 22-object graph | 44 actual compiler calls, 29 external rel32 bindings, 30 exports; independent required stack 107248 bytes | [Build and stack observations](../validation/exec-joint-path-reserve-static-v1-20261231/checkpoint/checkpoint.json); full archive and controls pending |
| Joint live/bound gates | Four actual compiler calls; same-allocation smoke reads 122880 context bytes with zero writes or gate PMM calls | [Observed host records and fixed fixture](../validation/exec-joint-context-checkpoint-20261231/README.md) |

The 22-object 65536-byte diagnostic reports insufficient margin; 262144 bytes passes the original policy. The result applies to this independently analyzed synchronous graph. It changes no configured stack and does not qualify a later combined caller.

Both original failures remain retained: the partial-allocation test's mistaken EIO expectations (corrected to the original allocator's ENOMEM result), and the decoder's exact seven-byte NOP case. Their narrowly scoped corrections did not alter the HIA allocator or permit arbitrary padding.

The once-launched 109-case joint-context suite was last observed running. The execution tunnel subsequently stopped polling, so its final result is unobserved. The graph's 17-control launch also has an unknown outcome. Original identities and observations remain recorded; neither unknown launch was repeated.

## Remaining exec integration

The current pathname caller has the privileged user-view contract. Its privileged effect cannot enter an ordinary import under the existing terminal allowlist. The next composition must retain the fixed caller body with exact private renaming and add ordinary complete binding admission while keeping that allowlist unchanged.

Installed MM and ownership consumers must admit the current eight-frame image and its new page-table location while preserving the original six-frame path. Physical materialization, current topology and shared-alias checks, original handoff, post-handoff failure ownership, selective live-context and syscall-frame publication, TLB sequencing and old-frame retirement must then form one coherent terminal.

The prepared packet contains PMM snapshots from before reservation. Copying its whole after-context over live context would discard the new allocation. The current-context gate instead compares the live PMM interval with the unique lease's full after metadata. The eventual terminal must preserve that transition.

Generated-subject, guest and hardware-publication counts for this increment are zero. The new path is not installed as syscall 59.

## Whole-Linux scope

The complete ledger was reread at the exact reference above. It still targets all pinned Linux 7.3.4 source and behavior.

| Inventory | IN_PROGRESS | NOT_IMPLEMENTED | Total |
| --- | ---: | ---: | ---: |
| Whole-system acceptance gates | 13 | 4 | 17 |
| x86 syscall-table rows | 42 | 380 | 422 |
| Source-family obligations | 8 | 651 | 659 |

These are obligation statuses, not completion percentages. Both inventory_complete and full_rewrite_complete remain false.

The four not-implemented whole-system gates cover concurrency, upstream acceptance suites, unmodified workloads and final HIA closure. The thirteen partial gates still require complete inventory, HIA target purity, machine semantics, reproducible builds, all baseline architectures/platforms, memory management, scheduling/processes, Linux user ABI, filesystems, block devices, networking, drivers and security/isolation.

The default-runtime sequence still includes process-owned execve, heap/brk integration and arch_prctl, followed by clone/fork/vfork/wait, mutable filesystem namespaces and socket readiness. The ledger marks execve and brk partial; clone, fork, vfork, wait4 and arch_prctl remain NOT_IMPLEMENTED. Existing components support those integrations but do not close their full Linux obligations.

The [machine-readable record](../validation/joint-exec-progress-20261231.json) binds all six new source blobs and four evidence hashes. The [complete coverage ledger](../compatibility/coverage.json) keeps every existing status and acceptance rule; this update appends the private-exec evidence and source paths only.
