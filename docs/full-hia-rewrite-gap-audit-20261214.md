# Full HIA Linux Kernel Rewrite: Gap Audit

## Current source and progress update — 2026-12-18

The runtime91 implementation was published on main as
`d7bed0488b6cfd8acd5264cb907531c38127cf5c`.
The runtime93 integration candidate was published as
`d587079d7b23d7cb5756756c872e8c837f77171c` on
`codex/hia-activation-start-runtime93-20261218-8fc1`.
The latter is a candidate source publication with component evidence; its complete
runtime build and guest campaign remain pending. Evidence below is attributed to
its own source and must be requalified when a later candidate changes its inputs.

The source snapshot contains **410 HIA files under `src/`**. The historical
318-file number below belongs to the 2026-12-10 closure record and is not the
current source count. The current `compatibility/coverage.json` still records:

| Obligation | Current ledger state |
| --- | --- |
| Whole-system gates | 17 total: 12 `IN_PROGRESS`, 5 `NOT_IMPLEMENTED` |
| x86 syscall-table rows | 422 total: 39 `IN_PROGRESS`, 383 `NOT_IMPLEMENTED` |
| Source-family obligations | 347: arch 21, drivers 144, fs 76, net 66, security 13, kernel 22, mm 5 |
| Complete source inventory | `inventory_complete=false` |
| Complete Linux rewrite | `full_rewrite_complete=false`; full Linux acceptance `HOLD` |

These are overlapping obligations, not a completion percentage. The five gates
marked `NOT_IMPLEMENTED` are scheduler/processes, concurrency/ordering, upstream
test compatibility, whole-system workloads, and full HIA closure. Bounded
scheduler or process fixtures do not by themselves close their whole-system gate.

### Implementation and evidence in the current continuation

| Source | Change | Observed evidence | Remaining qualification |
| --- | --- | --- | --- |
| `61b75bf7d07708f963ae549240e3a285bec57b9f` | Native HIA HMAC-SHA256 composed with unchanged original SHA-256 providers | 373 native calls, 294 oracle comparisons, seven RFC vectors, 57 provider-failure cases, native and host evidence retained in `validation/native-hmac-sha256-20261218/` | Kernel API integration and any constant-time claim need their own evidence |
| `d7bed0488b6cfd8acd5264cb907531c38127cf5c` | Runtime91 moves normal syscall callback completion into HIA; assembly retains frame return transport | Complete native build and independent readback; 1,248 host calls, 96 transport returns, 62 binding controls, 19 callback-stack controls, 57 exit-stack controls; 12 readonly guest boots with 308 syscalls and 308 completed returns | Normal/process campaign final qualification; complete runtime matrix for this source |
| `d587079d7b23d7cb5756756c872e8c837f77171c` | Runtime92/93 add HIA fatal-stop coordination and descriptor activation coordination with original shared privileged terminals | Stop component 3,459 calls and 768 transport entries; descriptor activation component 966 calls and 368 transport entries; both ELF formats checked for the ordered two-caller bootcall metadata aggregate | Complete 93-object build, whole-image bindings and stack proofs, all dedicated guest campaigns, complete runtime matrix |

The normal runtime91 retry executed all twelve cases with individual `PASS`
results, then received `SIGKILL` before the final custody verification completed.
Its top-level report remains `FAIL`; it is not accepted as a completed campaign.
The failed runtime92 build and earlier interrupted verification attempts are
retained separately and receive no qualification credit. A verified readonly
campaign does not substitute for the missing normal/process campaign or the full
runtime matrix. The exact operating-system cause of the signal was not retained.

The next integration step is paging activation: one native HIA coordinator calls
the existing CR3 reload and PIC masking terminals in order. It must preserve all
93 predecessor objects, the separate physical authority of the two adjacent
16-byte observation roots, full-width refusal propagation, and the absence of
subsequent device/snapshot execution after refusal. The proposed 94-object image
requires three contiguous bootcall metadata blocks and fresh runtime evidence.
Its source work does not close any whole-Linux obligation by declaration.

### Dependency order for the remaining work

1. Complete the current runtime's native build, identity readback, physical-view
   and stack proofs, positive guests and refusal guests on one frozen source.
2. Replace remaining assembly-owned kernel decisions with native HIA while
   preserving each existing platform and ABI boundary's observed behavior.
3. Activate the existing memory, syscall and process components through actual
   runtime ownership and lifecycle paths, including allocation failure, teardown,
   restart, signals, concurrency and user-memory faults where applicable.
4. Extend implementation and independent Linux differential evidence across every
   inventoried architecture, driver, filesystem, network and security obligation.
5. Complete source/behavior inventory, upstream tests and whole-system workloads
   before changing the whole-kernel closure flags.

## Historical snapshot — 2026-12-14

## Snapshot and conclusion

This audit records the repository state inspected on 2026-12-14. The inspected `main` ref resolved to commit `c140549d67563f9f00ffb7536a78ffb908d525be`.

**Result: HOLD — the complete Linux kernel rewrite is not closed.** This is not a claim that the existing HIA work is small: the repository contains substantial native HIA components, compiler locks, guest campaigns, Linux differential references, and detailed engineering notes. Those bounded results must not be conflated with a complete HIA-native Linux kernel.

The repository's own whole-target closure record, `validation/pinned-linux-shmem-reference-20261210/whole-target-closure.json`, reports:

- `status: HOLD`
- `independently_qualified: false`
- `mechanical_conditions_complete: false`
- `hia_source_count: 318`
- `flags_pending: inventory_complete, full_rewrite_complete`
- `pending_counts.gates: 17`
- `pending_counts.x86_syscall_rows: 422`
- Missing evidence counts: 6 gates, 347 source obligations, and 397 syscall obligations.
- 40 explicitly enumerated non-HIA target-source files remain, primarily x86-64 assembly/bridge/include files.

The closure record pins the Linux baseline to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` (Linux 7.3.4). Its own limitation is important: receipts are untrusted declarations; even a mechanically ready result would not prove the evidence claims, full Linux compatibility, or HIA semantic safety. Independent review of the exact candidate remains required.

## Unclosed gates

The closure record lists all 17 pending gates:

1. `scope-source-inventory`
2. `hia-target-purity`
3. `hia-machine-semantics`
4. `reproducible-build`
5. `boot-platforms`
6. `memory-management`
7. `scheduler-processes`
8. `linux-user-abi`
9. `vfs-filesystems`
10. `block-storage`
11. `networking`
12. `drivers-platforms`
13. `security-isolation`
14. `concurrency-ordering`
15. `upstream-test-compatibility`
16. `whole-system-workloads`
17. `full-hia-closure`

These are acceptance obligations, not a suggested two-task-per-hour schedule. Work must proceed across independent source families where dependencies permit, while preserving a single coherent candidate identity and evidence chain.

## Immediate blockers evidenced by the current closure record

### 1. Source inventory and source-bound evidence

The closure checker requires the entire pinned Linux source and behavior; it explicitly says that the first x86-64 tranche does not reduce the scope. The current closure record still reports 347 source evidence obligations missing. The next step is to reconcile every upstream source identity against its candidate implementation and attach evidence bound to the exact candidate source hash. A source-family count or a generated manifest alone is not proof of implementation.

### 2. HIA target purity

The closure record enumerates 40 target-source files that are not HIA. They include the boot entry, native privileged-operation bridges, guest PIT/IRQ paths, networking views, and VFS guest bridges. Each must be classified as either:
- replaced by HIA-native code and removed from the target execution path; or
- explicitly justified as a minimal platform/ABI boundary, with a documented and tested contract.

The stated target is a fully HIA-rewritten Linux kernel, so unexplained executable assembly or C bridge dependencies cannot be silently counted as completion.

### 3. Linux syscall and ABI coverage

The closure record still has 422 x86 syscall rows pending and 397 syscall evidence items missing. Coverage must establish exact register widths, argument validation, error precedence, side effects, signal/restart behavior, memory-fault behavior, and architecture-specific ABI semantics. A selected syscall subset or bounded guest fixture is not full Linux ABI closure.

### 4. Machine semantics and compiler trust

The repository locks compiler inputs and records self-rebuild steps, which is useful reproducibility evidence. It does not establish compiler correctness, HIA memory-model soundness, privileged-instruction safety, complete instruction semantics, or the absence of unsound lowering. These require independent semantic tests, adversarial negative tests, differential execution, and a reviewable compiler trust boundary.

### 5. Whole-system behavior

The pending gates explicitly include boot platforms, memory management, scheduling/processes, VFS/filesystems, block storage, networking, drivers/platforms, security/isolation, concurrency/ordering, upstream tests, and whole-system workloads. A single fixed init process, one BSP, bounded resident files, or a narrow PC/Q35 campaign cannot satisfy general Linux behavior, SMP, device coverage, or workload compatibility.

## Required closure protocol

For each source obligation and gate:

1. Identify the exact pinned upstream source/behavior and its candidate HIA implementation.
2. Bind the implementation to the exact candidate source digest and compiler/toolchain lock.
3. Build from a clean, reproducible environment; retain the exact image, map, object identities, and logs.
4. Run positive, negative, fault-injection, concurrency, and differential tests against the pinned Linux reference where applicable.
5. Have an independent checker validate raw evidence rather than trusting a receipt's self-declared PASS.
6. Recompute the whole-candidate digest after every source change; invalidate and rerun evidence whose inputs changed.
7. Close the gate only when all obligations in its scope are independently reviewed. Never edit status fields to manufacture closure.

## Work boundary for this audit commit

This commit adds an audit record only. It does not modify kernel implementation, alter the closure manifest, waive any gate, or claim that the rewrite is complete. The next engineering work should begin with the highest-leverage blockers: complete and reconcile the pinned source inventory, make the HIA/non-HIA execution boundary explicit, and build an independently verifiable per-source/per-syscall evidence pipeline. Then implementation can proceed in parallel by subsystem without losing whole-candidate reproducibility.
