# Full HIA Linux Kernel Rewrite: Gap Audit (2026-12-14)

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
