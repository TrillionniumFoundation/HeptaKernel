# Full-HIA rewrite progress: b6dee9659703

Reviewed main: [1abbf8a64529ae37e73e60f8d256873fa834619f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1abbf8a64529ae37e73e60f8d256873fa834619f). Baseline: 4b3cdee511cf24e04bd450244f7e51a50b8aa7c0. This run has published 21 implementation and validation batches. Updates use an expected-parent check followed by independent branch readback.

Full Linux acceptance remains **HOLD**. The completion flags and scope have not been reduced.

## Current coverage

Counts were read from compatibility/coverage.json at immutable Git blob 2537803d0b4850cecf6b64ed9dde4f6ab81c02e7, 1058799 bytes. Linux baseline: 7.3.4, commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

| Inventory | Total | IN_PROGRESS | NOT_IMPLEMENTED | Complete |
| --- | ---: | ---: | ---: | ---: |
| Whole-system gates | 17 | 13 | 4 | 0 |
| x86-64 syscall table rows | 422 | 42 | 380 | 0 |
| Source-family obligations | 659 | 5 | 654 | 0 |
| Architecture obligations, included above | 22 | 0 | 22 | 0 |
| Driver-family obligations, included above | 145 | 2 | 143 | 0 |

These are acceptance obligations, not a percentage of Linux rewritten. The source-family inventory also includes documentation, tooling and configuration. The architecture/driver counts are not counts of supported architectures/devices. inventory_complete and full_rewrite_complete remain false.

## Default runtime and distinct candidates

The original 101-object runtime and 102-object configuration runtime have complete builds. The latter passed the original complete production configuration matrix: 24 actual boots, 696 captures and 696 returns; 16 configuration observations and eight early zero-header refusals. Its unchanged aggregate entry passed. See [production matrix](../validation/native-runtime102-production-v1-20261228/README.md).

The separate default101 close_range campaign retained eight boots, 328 returns, 56 close_range calls and 16 observed execve ENOSYS returns.

Default101/102 execve(59) and uname(63) still return ENOSYS. New exec components and the owned-uname static candidate are not default-path adoption. The exact pinned QEMU 10.0.13 and dependencies were restored in a private directory.

## New HIA exec components

| Component | Ordinary/link graph | Actual saved observations | Remaining integration |
| --- | --- | ---: | --- |
| Vector and startup stack preparation | Ordinary borrowed-view owner | 125 | Actual task-owner invocation |
| FD/ELF/vector joint plan | Nine objects, 21 ABI records, 12 relocations | 311 | Owned input and publication |
| Commit preparation | Twelve objects, 30 ABI records, 17 relocations | 89 | Complete callback stack and actual publication |
| Owned argv/envp capture | Four HIA objects and three external relocations | 191 public calls | Privileged copy success, pathname/image selection and default adoption |

Joint-plan standalone stack is 56,128/65,536 bytes; commit preparation is 64,432/65,536 bytes. Neither is a complete callback stack proof. Commit preparation preserves the actual raw160/context122880 roots and prepares FD/CLOEXEC, executable-pin, stack, return-frame and NONBLOCK changes only in private memory.

Capture's 191 calls comprise 138 main captures, 34 real HIA vector consumers, five real-graph refusals, four protected children, two incorrect HIA implementations and eight planner-status controls. The consumers produced 31 successes and three E2BIG results. Positive main transport uses an explicit C double. Actual privileged-copy successes and guest boots are zero. Fifteen saved-evidence alterations are rejected.

The consumer must first require the **current invocation's return value to equal zero**. Early shape/number refusal preserves the supplied workspace and can preserve an older READY header. The 191-call corpus did not deliberately feed a successful READY workspace back into an early refusal. This source-derived consequence and the actual execution coverage remain distinct; see [call contract](disk-init-production-exec-capture-v1-call-contract.md), [capture](disk-init-production-exec-capture-v1.md) and [preparation](disk-init-exec-commit-prepare-v1.md).

## uname, ext2 and retained native evidence

The initial UTS owner/frame route retained 3,746 frame calls, seven owner calls and every one of 3,707 legal output offsets. A separate compatibility fixture passed 38 boots and 66 captures/returns. The 103-object owned-uname candidate has complete static text/relocation/metadata/stack bindings and 15 rejected controls, but no owned guest qualification or default adoption.

Typed ext2 openat now uses bounded HIA string search. Candidate and retained original each ran 477 cases; 2,862 root observations and ten controls are retained. Its standalone stack is 64,288/65,536 bytes.

The separate opt-in close_range/exec fixture and the default101 close_range campaign retain separate image identities and counts. Their outcomes cannot be combined into default exec adoption.

| Retained campaign | Original entries | Saved records | Evidence boundary |
| --- | ---: | ---: | --- |
| fstat, path-stat, newfstatat | 39,475 | 39,306 | fstat/newfstatat full objects match102; path-stat source membership only |
| Memory admission/startup/frame | 7,871 | Full original records retained | 530 C-provider calls counted separately |
| Anonymous memory and usercopy | 35,832 | 3,252 | Includes 32,580 zero-reader calls with aggregate-only original evidence |

The anon/usercopy saved replay checks 119,664,347 root bytes and 279,552 recorded guard bytes, with 15 negative controls. The original zero-reader campaign saved only four aggregate rows, with **zero per-call returns/roots/guards available for saved replay**. A new ordinary-helper observation task is addressing that gap. The standalone coordinator's complete caller does not match the candidate merely because its providers do. See [anon/usercopy evidence](../validation/native-disk-init-anon-usercopy-frontier-v1-20261228/README.md).

## Build efficiency and current work

The original managed-cache initializer/test passed, retained one selected revision and unchanged reports/images, and recomputed the required boot-stack proof. Four readback controls rejected missing, altered, candidate-only and missing-policy proof inputs.

A single unchanged full-verifier cProfile run took 341.028 seconds and recorded 1,226,428,656 calls. Full raw statistics are retained. Its complete 823,070,720-byte tar stream was losslessly recompressed to 3,601,084 bytes without dropping members. See [cache/profile evidence](../validation/native-runtime-cache-v1-20261228/README.md).

Three tasks were active at this snapshot:

- Current103 ordinary root pathname metadata build with original transport/stack gates.
- New ordinary zero-reader helper per-call observations and saved replay.
- Exact-source import parsing cache, boundary/freshness equivalence and original101 full build/proofs/image comparison.

The optimization is not yet credited as a whole-build speedup. It caches only immutable parsed import-name tuples by complete source bytes; filesystem selection, source reads and proof checks remain current.

Automatic platform review rejected the owned-uname guest action and a separate privileged exec-terminal action. Those actions were not retried. Actual image publication and owned guest qualification remain open.

## Whole-Linux acceptance boundaries

The actual task owner must connect capture, pathname/image selection, private planning and publication, with full callback-stack and failure/recovery qualification before default adoption.

General process/scheduler, fork/wait, signal/futex, SMP/RCU, memory-management, page-cache/reclaim/NUMA/IOMMU, VFS permissions/links/mounts/durability, network, security, architecture and driver obligations remain. Applicable pinned upstream suites and unmodified Linux workloads must pass on one exact candidate with complete HIA target provenance.

Saved replay adds zero new native calls/guest boots. C transport success is not privileged execution. Component scope is not full Linux completion. This record does not claim 40 hours of continuous operation.

| Gate | Current state | Acceptance |
| --- | --- | --- |
| scope-source-inventory | IN_PROGRESS | Enumerate every tracked path, every arch ABI, Kconfig symbol, exported UAPI and driver ID at the fixed commit. Bind the inventory to a full tree digest; no truncated recursive tree accepted. |
| hia-target-purity | IN_PROGRESS | Every executable target section has HIA provenance. No C/Rust/assembly implementation, generated raw-byte payload, hidden interpreter or foreign runtime in the kernel. Host tools are recorded separately. |
| hia-machine-semantics | IN_PROGRESS | Verified privilege, exception entry/return, port I/O, MMIO, atomics, fences, SMP ordering, executable/data sections, static storage, address-space access, relocation and freestanding calling-convention support. |
| reproducible-build | IN_PROGRESS | Pin HIA/toolchain/linker inputs, source revision, config, architecture, host tools and artifact hashes. Independently rebuild the exact candidate without network/runtime downloads. |
| boot-platforms | IN_PROGRESS | Firmware/boot protocol entry, mode transition, CPU setup, memory map, page tables, exception recovery and clock initialization verified on declared emulator and hardware matrices. |
| memory-management | IN_PROGRESS | Reserved memory, ownership, allocation/free, page faults, copy-on-write, page cache, reclaim, swap, NUMA, hotplug, OOM, DMA/IOMMU mappings and permissions verified under faults and concurrency. |
| scheduler-processes | IN_PROGRESS | Preemption, SMP, timers, context switches, FPU/SIMD state, clone/fork/exec/wait, signals, restart semantics, affinity, priorities and accounting verified. |
| linux-user-abi | IN_PROGRESS | Every native and compat syscall entry, errno, structure layout, alignment, ioctl, netlink, procfs/sysfs interface and vDSO contract mapped to independent differential tests. |
| vfs-filesystems | IN_PROGRESS | Path resolution, permissions, symlinks, rename/unlink, mount namespaces, caches and all filesystem families mapped; persistent filesystems pass crash/durability and corruption checks. |
| block-storage | IN_PROGRESS | Discovery, I/O queues, partitions, flush/barrier, discard, hotplug, timeout and error recovery work with real or emulated devices. |
| networking | IN_PROGRESS | Sockets, protocol states, packet parsing, routing, netfilter, namespaces, congestion, checksums, timeouts and hostile-packet tests verified against an independent peer/oracle. |
| drivers-platforms | IN_PROGRESS | Driver inventory includes driver/config IDs and hardware IDs, initialization, I/O, shutdown, suspend/resume, DMA, IRQ and failure-recovery acceptance. |
| security-isolation | IN_PROGRESS | Credentials, capabilities, LSM, seccomp, namespaces, cgroups, key management and user/kernel separation tested with negative unauthorized-access cases and resource exhaustion. |
| concurrency-ordering | NOT_IMPLEMENTED | Interrupt/SMP races, preemption, lock ordering, RCU, atomics, barriers and device ordering checked using independent litmus/torture tests and documented HIA semantics. |
| upstream-test-compatibility | NOT_IMPLEMENTED | Run selected then complete applicable kselftest and LTP manifests and subsystem suites on reference Linux and HeptaKernel. Preserve all expected IDs, failures, skips, unsupported and timeouts separately. |
| whole-system-workloads | NOT_IMPLEMENTED | Boot a userspace distribution, run unmodified executables and development workloads, exercise persistence/networking/reboot and collect resource/performance/long-duration evidence. |
| full-hia-closure | NOT_IMPLEMENTED | All other gates accepted at the same candidate commit; no unresolved source/ABI/architecture/driver obligation; no placeholder/ENOSYS completion credit; independent review and evidence replay. |

## Published batches

| Batch | Commit | Change |
| --- | --- | --- |
| 1 | [88be39f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/88be39fad9d1e21a37185c480d8f904d6545804e) | feat(uname): add HIA initial UTS owner and complete raw-frame route |
| 2 | [e08aac0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e08aac0f83ce8fc4ccb1b00e67a97dff29e2682d) | feat(uname): add disk-init output through owned usercopy |
| 3 | [20d396e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/20d396ee97a823849785b80c28a1a34360502767) | test(uname): qualify real CPL3 syscall capture and return |
| 4 | [b90afb0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b90afb00f848ba798fcb31d0e8042c68bb6113ae) | test(vfs): qualify close_range CLOEXEC across repeated exec |
| 5 | [2949baa](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2949baa4c4277e655268299bce2ee1c3214a99c1) | feat(ext2): use bounded HIA string search in typed openat |
| 6 | [5017a0e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/5017a0e513245c8a476f8b38cff18947f3fc4c74) | test(uname): preserve fresh exhaustive native observations |
| 7 | [e1e4fb9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e1e4fb95d217752ccfdef643c3b00bde11dd15a9) | test(vfs): retain current native stat frontier evidence |
| 8 | [026f650](https://github.com/TrillionniumFoundation/HeptaKernel/commit/026f6506e0641e78987004c89e0bdeac288c2a18) | feat(uname): statically bind owned usercopy into the 103-object runtime |
| 9 | [2eeda5e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2eeda5e827171363531b05ee45b366444d7f3f20) | docs(coverage): record bounded uname implementation progress |
| 10 | [bf4c268](https://github.com/TrillionniumFoundation/HeptaKernel/commit/bf4c268cc5e5a120f8741e63fddfceb328659bb3) | feat(exec): add HIA vector scan and private stack preparation |
| 11 | [c65db69](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c65db693b7b5973dd2d4fc9527ffe6a655673126) | test(vfs): retain default runtime close_range execution evidence |
| 12 | [c1a0398](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c1a0398880a8f56b58f4e84d85541c21152ae42f) | feat(exec): bind FD image and startup stack in a HIA private plan |
| 13 | [78a5ac0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/78a5ac074359649ed967ff6dab29e01c2476db37) | build(qemu): restore the retained test binary in a private tool directory |
| 14 | [77e7ad4](https://github.com/TrillionniumFoundation/HeptaKernel/commit/77e7ad4c0c3475e9a82cc47c323f794171f16b1c) | build(exec): expose native private-plan qualification through Make |
| 15 | [18350b9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/18350b9e122c0421acffe547db7861a9565d1346) | test(exec): retain native fetch preparation and ELF page evidence |
| 16 | [b6effa5](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b6effa53db7f1ceb28c24eb1908882205846be26) | test(memory): retain native admission startup and frame observations |
| 17 | [06f3911](https://github.com/TrillionniumFoundation/HeptaKernel/commit/06f39115bbc568598c46412eb78d5980b8f5b877) | test(runtime): retain the complete 102-object production configuration matrix |
| 18 | [9d87350](https://github.com/TrillionniumFoundation/HeptaKernel/commit/9d87350a0f2041329a4014c017bcdb670279e8f2) | test(memory): retain anonymous-memory and usercopy native evidence |
| 19 | [787a744](https://github.com/TrillionniumFoundation/HeptaKernel/commit/787a744e486f6680ac049f1b5e49d0ede965dc12) | test(build): retain managed runtime cache and verifier profiling evidence |
| 20 | [06b14b2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/06b14b2c2a46c415b1f863a7ef2572ad47f2471a) | feat(exec): prepare image FD and return-frame changes in ordinary HIA memory |
| 21 | [1abbf8a](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1abbf8a64529ae37e73e60f8d256873fa834619f) | feat(exec): capture owned argv and envp into a private HIA window |

The [machine-readable record](../validation/hia-rewrite-progress-20261228-b6de.json) binds the source inventory, batch commits and scope of each result. Later completed batches require a new update.
