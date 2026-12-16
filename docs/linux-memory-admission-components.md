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
| [MM-policy payload](disk-init-mm-policy-payload.md) | Complete ELF and observations144 to payload192; capture and validation before publication | [49914605125](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49914605125) |
| [Live-child MM-policy lifecycle](task-mm-policy-lifetime.md) | Three exports; init, full-record replacement, retained invalidation of record352 | [49916548732](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49916548732) |

The first four runs bind source `21825192`; the last two bind `ebf9bf0a` and `5498375d`. These jobs compile original source and inspect objects without entering the emitted subjects. The first three scalar components also have finite, exact-object machine relations at `ca1ff26`. Component stack and mlock relation records have their own checker/report identities and scope.

The payload and lifecycle jobs bind `522a4f3f` and `8771a7a4`, respectively. Their complete original objects match the independently retained local objects. The full CI archives, 2,651 and 2,652 regular members respectively, have complete independent byte/hash readbacks under their [payload](../validation/mm-policy-payload-8180-20261216/compile-ci/) and [lifecycle](../validation/task-mm-policy-lifetime-8180-20261216/compile-ci/) evidence directories. These jobs qualify compilation and static binding, with zero subject, library, prelink or guest entries.

The [source model](mm-policy-source-model.md) has 575 snapshot and 1,478 payload PASS cases; the [lifecycle campaign](task-mm-policy-lifetime-source-model.md) has 2,532 calls in complete PASS receipts, including 17 persistent-storage steps and six explicit identity refusals. Source interpretation does not qualify machine execution. The [payload stack analysis](mm-policy-payload-stack.md) covers all 34,939 original text bytes while distinguishing the public closure from the private formatter; the public incoming-inclusive bound is 11,696 bytes and the unchanged capacity policy requires 39,184 component-only bytes.

## Semantics to preserve

The ELF file-backed and memory-backed endpoints differ. Its record is not an accepted process image or current break. The brk state's `resource_byte_limit` is an absolute virtual-address ceiling, distinct from Linux `RLIMIT_DATA`. Soft/hard resource limits are bytes; `locked_vm` is pages.

The snapshot validates inputs and captures all source words before writing its result, publishing magic last. That ordering alone does not make concurrently supplied buffers a coherent process snapshot. A supplied capability Boolean is not authenticated process authority.

The mlock primitive retains wrapping page addition and floor shifts, without introduced saturation, round-up, overflow refusal or infinity shortcut. Its ABI retains effects value 8. It does not change the shared zero-effect scalar compiler.

Raw minimum and data-limit checks precede alignment, same-page and shrink handling. Growth additionally needs placement and lock admission; the pinned Linux placement error precedes mlock admission.

## Current missing integration

The shared VM coordinator still has ten imports. Its brk route is `native_disk_init_brk_syscall -> bc_plan -> native_disk_init_brk_plan`. It does not call the new preflight, mlock, ELF-accounting or snapshot entries. The default VM frame still selects v1 `native_disk_init_anon_ownership`.

Two concrete producer conflicts are now identified. The default frame bridge supplies PID/TID 1 and parent PID 0, while the unchanged task-terminal ledger requires a positive, distinct parent. The live-child lifecycle correctly refuses that init identity. It needs an independent init-owner producer and real context/allocation binding, not a fabricated child lineage.

The default boot and anonymous publication still use `HKVMC001/HKVMR001`. Offsets 360/368/376 in the old publication are required-zero reserved words, not live v2 epoch/heap facts. Writing v2 values there makes old validators refuse. Default frame and user-copy consumers must migrate with their producer; assigning a new epoch alone does not establish a coherent v2 owner. The new payload observes supplied buffers, not a currently running process.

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

