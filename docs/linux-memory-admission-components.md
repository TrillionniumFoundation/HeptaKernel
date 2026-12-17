# Memory admission integration

This guide distinguishes the retained active runtime at
`255dbe3992576596bbbf57732f1fc01cb13714db`, inactive HIA migration sources and
their separately qualified component results. The [full-target audit](../validation/full-target-blockers-8180-20261216/audit.json)
retains its earlier inventory snapshot. A [fresh full-byte readback](../validation/full-target-blockers-8180-20261216/source-identity-readback-current.json)
at `010129a40c878d0c326ddb4f5372bd8004bca23c` confirms that the five audited
ledger/active-wiring files are unchanged. The new source and evidence below add
component progress; they do not reclassify a complete Linux obligation.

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

## Shared-VM and initial-task migration components

The newer source line provides an independent initial-task owner for PID/TGID 1
and PPID 0, while leaving the live-child lifecycle contract unchanged. Its
[ordinary-buffer source model](disk-init-task-owner-source-model.md) has 3,377
attempts: 3,374 completed HIA source calls and three pre-entry alias refusals.
The [readonly callback guard](disk-init-task-owner-guard.md) has 277 completed
source calls and no stores. Guard success checks the supplied owner/frame/RSP
relations under its stated caller assumptions; it does not authenticate the
record's origin.

The [owner](disk-init-task-owner-compile.md) and
[guard](disk-init-task-owner-guard-compile.md) each have two identical original
compiler outputs and one static link. The [startup coordinator](disk-init-task-owner-start-compilation.md)
also has two original compiler outputs and a closed four-object static link.
It performs readonly preflight, ends its temporary borrows, calls the original
context provider, tests the complete u64 result and publishes owner metadata
only after zero. The [component stack results](disk-init-task-owner-component-stack.md)
require 27,376 bytes for owner-start and 19,360 for guard under the unchanged
policy. Actual storage, caller and task/MM lifetime binding remain open.

The [shared-VM seed source model](disk-init-shared-vm-seed-source-model.md)
completed 2,483 HIA calls plus three pre-entry alias refusals. Its 105 successes
each write exactly 120 bytes in the declared intervals, with magic published
last; all ordinary refusals perform zero stores. An interrupted first campaign
is retained separately and receives no complete-campaign qualification.
The seed must receive the actual immutable ELF prefix after successful loader
alias retirement and a separately authenticated absolute address ceiling. Its
configuration writes do not initialize live PMM/book/brk/publication ownership.

The [new frame sources](disk-init-shared-frames.md) preserve the stable public
init and usercopy names and compose shared anonymous/heap/usercopy providers.
Their [original objects](disk-init-shared-frame-compilation.md) retain all five
VM exports, two usercopy exports, 37 metadata records and 54 external CALLs.
The [candidate graph](disk-init-shared-frame-candidate-graph.md) closes 93 objects,
102 exports, 93 import records and 130 external CALLs. It retains 84 original
objects, replaces six old providers with nine v2 objects and deduplicates five
unchanged shared providers. The candidate excludes seed, task-owner and assembly
caller objects; its single static link is not an activated runtime.

The [eight component stack closures](disk-init-shared-frame-component-stack.md)
use the fixed original analyzer and policy. Stable usercopy requires 174,400
bytes of its 262,144-byte syscall capacity; anon-start requires 61,600 of 65,536
boot bytes. Those figures include the incoming CALL but exclude the actual
outer caller, exception/interrupt nesting and complete architectural entry.

## Semantics to preserve

The ELF file-backed and memory-backed endpoints differ. Its record is not an accepted process image or current break. The brk state's `resource_byte_limit` is an absolute virtual-address ceiling, distinct from Linux `RLIMIT_DATA`. Soft/hard resource limits are bytes; `locked_vm` is pages.

The snapshot validates inputs and captures all source words before writing its result, publishing magic last. That ordering alone does not make concurrently supplied buffers a coherent process snapshot. A supplied capability Boolean is not authenticated process authority.

The mlock primitive retains wrapping page addition and floor shifts, without introduced saturation, round-up, overflow refusal or infinity shortcut. Its ABI retains effects value 8. It does not change the shared zero-effect scalar compiler.

Raw minimum and data-limit checks precede alignment, same-page and shrink handling. Growth additionally needs placement and lock admission; the pinned Linux placement error precedes mlock admission.

## Current missing integration

The retained standalone shared-VM coordinator has ten imports. The newer
composed VM frame has eleven imports and the composed usercopy frame has
nineteen. In these frozen sources, the brk route remains
`native_disk_init_brk_syscall -> bc_plan -> native_disk_init_brk_plan`: it does
not call the data-limit/brk-preflight or mlock entries. The active default
VM frame still selects v1 `native_disk_init_anon_ownership`; the new candidate
and its stable export wrappers have not replaced that active graph.

Two concrete producer conflicts are now identified. The default frame bridge supplies PID/TID 1 and parent PID 0, while the unchanged task-terminal ledger requires a positive, distinct parent. The live-child lifecycle correctly refuses that init identity. The independent init-owner source and original compilation now exist; real context/allocation and lifetime binding remain open.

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

