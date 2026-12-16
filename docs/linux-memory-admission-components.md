# Memory admission integration

This records the source wiring at `96776bc667adaa326379b525eba913e2b4ce1260`. The [full-target audit](../validation/full-target-blockers-8180-20261216/audit.json) retains its earlier source snapshot. The [current readback](../validation/full-target-blockers-8180-20261216/source-identity-readback.json) confirms that the five relevant ledger and active-wiring files are unchanged.

## Implemented HIA components

| Component | Contract | Successful original compile CI |
| --- | --- | --- |
| [Data limit](linux-data-rlimit.md) | Five u64 inputs; Linux wrapping arithmetic, infinity case and ENOSPC result | [49786304272](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304272) |
| [mmap hint](linux-mmap-hint.md) | Page-floor hint and minimum-address rounding | [49786304047](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304047) |
| [brk preflight](linux-brk-preflight.md) | Raw minimum first, then raw data-limit check | [49786304151](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304151) |
| [ELF accounting](disk-init-elf-accounting.md) | Bounded image to 48-byte accounting record | [49786304036](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304036) |
| [Data-limit snapshot](disk-init-data-rlimit-snapshot.md) | Validated brk64 and limits16 to record104, capture before publication | [49788236988](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49788236988) |
| [Future mlock](linux-mlock-future.md) | Five u64 inputs; strict fact encodings and original page-count arithmetic | [49789504048](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49789504048) |

The first four runs bind source `21825192`; the last two bind `ebf9bf0a` and `5498375d`. These jobs compile original source and inspect objects without entering the emitted subjects. The first three scalar components also have finite, exact-object machine relations at `ca1ff26`. Component stack and mlock relation records have their own checker/report identities and scope.

## Semantics to preserve

The ELF file-backed and memory-backed endpoints differ. Its record is not an accepted process image or current break. The brk state's `resource_byte_limit` is an absolute virtual-address ceiling, distinct from Linux `RLIMIT_DATA`. Soft/hard resource limits are bytes; `locked_vm` is pages.

The snapshot validates inputs and captures all source words before writing its result, publishing magic last. That ordering alone does not make concurrently supplied buffers a coherent process snapshot. A supplied capability Boolean is not authenticated process authority.

The mlock primitive retains wrapping page addition and floor shifts, without introduced saturation, round-up, overflow refusal or infinity shortcut. Its ABI retains effects value 8. It does not change the shared zero-effect scalar compiler.

Raw minimum and data-limit checks precede alignment, same-page and shrink handling. Growth additionally needs placement and lock admission; the pinned Linux placement error precedes mlock admission.

## Current missing integration

The shared VM coordinator still has ten imports. Its brk route is `native_disk_init_brk_syscall -> bc_plan -> native_disk_init_brk_plan`. It does not call the new preflight, mlock, ELF-accounting or snapshot entries. The default VM frame still selects v1 `native_disk_init_anon_ownership`.

The next implementation must establish these dependencies:

1. A kernel-owned association between current task incarnation, MM lifetime, accepted image, brk state, limits and lock/credential policy, including exec, exit and reuse.
2. A same-owner, stable-generation capture of endpoints, min/current break, soft/hard limits, locked pages and authenticated facts.
3. Ordered HIA composition preserving the Linux decisions and byte/address/page distinctions.
4. One 5,184-byte v2 ownership union, global epoch and actual PT0 obligations across anonymous memory, heap and usercopy consumers.
5. Actual physical zero/publication/transfer outcomes and preservation of previous state on failure.
6. Real syscall/frame/process roots, complete transitive caller stack and architectural return for one exact image. Component stack estimates exclude outer caller debt.
7. General process/VMA/concurrency behavior and independent pinned Linux/upstream workloads.

Pointers, task numbers and default Boolean fields cannot supply the absent authority. Existing compile/static receipts do not close these active-runtime obligations.

## Original whole-Linux target

| Inventory | In progress | Not implemented | Complete |
| --- | ---: | ---: | ---: |
| 17 whole-system gates | 12 | 5 | 0 |
| 422 x86 syscall-table rows | 39 | 383 | 0 |
| 347 immediate source-family subdirectories | 3 | 344 | 0 |

The syscall rows comprise 339 common, 47 native-64 and 36 x32-specific entries, with 386 distinct names. The special x32 rows do not enumerate the entire x32 ABI. The five MM source-family rows are immediate subdirectories, not all MM semantics. Categories overlap: do not sum them as blockers or compute a completion percentage.

Scheduler/processes, concurrency/ordering, upstream test compatibility, whole-system workloads and full HIA closure remain unimplemented whole-system gates. General faults, COW, reclaim/swap, SMP/RCU, credentials, storage durability, networking, all baseline architectures/drivers and unmodified userspace remain in scope. The ledger retains `inventory_complete=false`, `full_rewrite_complete=false` and Linux acceptance `HOLD`.
