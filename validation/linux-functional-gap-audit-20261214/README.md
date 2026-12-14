# Default-runtime Linux functionality audit

**The highest-priority new functional boundary after the current boot/return coordination work is process-owned execve(59) in the default disk runtime.** This is a recommendation derived from the actual dispatch path and the explicit process limitations. The repository already has a separate bounded file-exec implementation, including argument vectors, descriptor staging and mapping publication. The missing work is the default runtime's ownership, transaction and dispatch integration.

This read-only audit pins main `84d9f2833b1a9f72898c668914f0ad47a4a13c52` and candidate96 `81d776f5e438f331ee8d8b8044b1625d9f1ff72e`. It changes no implementation, executes no native or host test and adds no execution credit. Main still contains runtime87. The coverage ledger, runtime documentation and four router providers were retrieved again at this main and are byte-identical to the initial `8dc5eecc` audit. [snapshot.json](snapshot.json) retains their identities, the compact obligation inventory and timed CI observation.

## Scope and ledger

The [coverage ledger](https://github.com/TrillionniumFoundation/HeptaKernel/blob/84d9f2833b1a9f72898c668914f0ad47a4a13c52/compatibility/coverage.json) targets the complete Linux 7.3.4 source and behavior baseline at `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The first x86-64 tranche does not reduce that scope. It states `full_rewrite_complete=false` and `inventory_complete=false`. Its completion rule requires independent evidence for every applicable gate and inventoried obligation at one exact candidate.

| Ledger dimension | Recorded obligations | Status |
| --- | ---: | --- |
| Acceptance gates | 17 | 12 IN_PROGRESS; 5 NOT_IMPLEMENTED |
| x86 syscall-table rows | 422 | 38 IN_PROGRESS; 384 NOT_IMPLEMENTED |
| Source-directory families | 347 | 3 IN_PROGRESS; 344 NOT_IMPLEMENTED |

The 422 entries comprise 339 common, 47 64-bit-specific and 36 x32-specific rows. They are table obligations, not 422 implemented calls or a complete accounting of every ABI behavior. Common rows do not establish complete x32 semantics. No gate is recorded as full-scope VERIFIED_SCOPE.

The five NOT_IMPLEMENTED gates are scheduler/processes, concurrency/ordering, upstream-test compatibility, whole-system workloads and full HIA closure. Memory, user ABI, filesystems, networking, drivers, security and the other six gates remain IN_PROGRESS.

| Family | Rows | IN_PROGRESS | NOT_IMPLEMENTED |
| --- | ---: | ---: | ---: |
| arch | 21 | 0 | 21 |
| drivers | 144 | 2 | 142 |
| fs | 76 | 1 | 75 |
| net | 66 | 0 | 66 |
| security | 13 | 0 | 13 |
| kernel | 22 | 0 | 22 |
| mm | 5 | 0 | 5 |

The three partial families are drivers/block, drivers/virtio and fs/ext2. A whole-family NOT_IMPLEMENTED label does not mean no bounded component exists. An IN_PROGRESS syscall row does not imply a route exists in the default runtime. Neither these inventory counts nor the native object count measures the fraction of Linux rewritten.

## Exact default execve gap

The [default runtime contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/84d9f2833b1a9f72898c668914f0ad47a4a13c52/docs/disk-init-runtime.md) explicitly excludes general process execution, execve, process creation/reaping, scheduling and general address-space management. The four providers below have identical Git blobs in main87 and candidate96.

| Source | Relevant selection |
| --- | --- |
| [disk_init_usercopy_frame.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/84d9f2833b1a9f72898c668914f0ad47a4a13c52/src/disk_init_usercopy_frame.hepta) | `native_disk_init_usercopy_frame` forwards its legacy branch to `native_disk_init_vm_frame`. |
| [disk_init_vm_frame.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/84d9f2833b1a9f72898c668914f0ad47a4a13c52/src/disk_init_vm_frame.hepta) | Only 9, 10 and 11 select the VM branch; ordinary requests reach `native_vfs_frame_bridge`. |
| [x86_vfs_frame_bridge.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/84d9f2833b1a9f72898c668914f0ad47a4a13c52/src/x86_vfs_frame_bridge.hepta) | Existing identity/exit/metadata selections do not select execve; remaining dispatch reaches the resident bridge and Linux VFS dispatcher. |
| [x86_linux_vfs_dispatch.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/84d9f2833b1a9f72898c668914f0ad47a4a13c52/src/x86_linux_vfs_dispatch.hepta) | There is no selector59. The unsupported block returns `18446744073709551578`, the u64 encoding of -38 / ENOSYS. |

This is a static conclusion for admitted existing roots, frame and process state. Earlier shape/state rejection may take another path. No new syscall59 execution was performed for this audit. A segment-selector constant59 in adapter source is not a syscall route.

The execve ledger row is IN_PROGRESS because separate bounded components and guest fixtures exist. That evidence must be preserved; it does not establish that the default disk runtime selects those components.

## Existing implementations and actual missing contract

The [file-backed exec contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/vfs-guest-file-exec.md) and [vfs_exec_image.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/src/vfs_exec_image.hepta) already prepare an executable/stack, recompute staged descriptor changes, validate materialized memory and publish a new mapping. Phase0 uses request4152, reply9024 and canonical state9024; phases1/2 use a 13456-byte transaction. The publisher checks the staged state before its parent-entry CAS and only then installs the prevalidated FD/OFD state and executable pin.

That owner uses the privileged kernel-tlb six-scalar profile. It is not an ordinary disjoint import. Its fixed code/data layout starts at 0x400000/0x600000, whereas default disk-init uses the separate 0x40000000 layout. Physical ownership, return selectors and address policy need an explicit composition contract.

The [existing vector extension](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/vfs-exec-vectors.md) already supports multiple argv entries, nonempty environments, empty strings and aliased source pointers in a captured 4 KiB page. It prepares a complete 4 KiB output stack and 16-byte-aligned RSP. Its base capacity expression is `8 * (argc + envc + 15) + copied_string_bytes <= 4096`; it emits AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_ENTRY and AT_NULL. General cross-page copying, larger stacks, AT_RANDOM/AT_EXECFN, credentials and the full startup contract remain outside that profile.

The [ordinary CLOEXEC primitive](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/vfs-fd-exec-close.md) already preflights its whole table and complete release-list capacity before mutation. A new transaction should use a private candidate copy, preserve live state on normal refusal, aggregate alias releases by OFD, and bind commit to the admitted generations and references. It must check candidate-inode writable descriptions before staging their closure. Mutable OFD generations are not stable identity keys for the separately stored NONBLOCK sidecar; future live commit must retain its complete begin/end lifecycle contract.

The [ELF metadata provider](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/native-elf64-load-metadata.md) already admits the static image and publishes entry, program-header offset, entry size and count. The header offset is a file offset; AT_PHDR needs translation through an admitted load segment. Its u32 admission status is not automatically a Linux errno. The [boot exec-prepare coordinator](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/native-disk-init-exec-prepare.md) mutates boot phase/count observations under a fixed boot contract, so wrapping it does not create a live-process exec transaction. The older elf64_start_stack boot provider has empty vectors; the richer vector algorithm already exists elsewhere.

The [ordinary exec return-frame constructor](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/src/x86_vfs_exec_return_frame.hepta) accepts request16, saved-state128 and frame160 with the old fixture's specific selectors/flags. Its finite source and host evidence do not automatically qualify the default runtime's architectural return.

An appropriate first ordinary component is a **private exec transaction preflight and plan**, with explicit request/image identity, generation, candidate inode, descriptor-release dependencies and owned-buffer layout. A successful plan is not a process replacement. Normal failure must preserve the live image, FD/OFD state and active return state. A freshness check over canonical state must not claim to cover unrelated sidecars or a concurrently mutable process.

Runtime adoption needs one defined commit boundary after all fallible path, ELF, argument, stack, physical ownership and descriptor preparation. Publication must bind exact admitted live state, preserve PID and surviving aliases, apply CLOEXEC/OFD releases once and transfer to the planned entry/stack. No fallible continuation may pretend that the old mapping is recoverable after an irreversible commit.

Actual acceptance requires program A invoking syscall59 through the default router and program B entering with the prepared vectors and stack; normal refusals must resume A with exact results and preserved old state. The complete same-candidate graph, physical binding, callback/return proof and existing stack budgets remain mandatory. Host plans, initial boot, old fixture runs and baseline51's original-exit proof cannot substitute for that result. Verification can use legally owned buffers and normal returns; this audit requests no deliberate memory fault or changed-machine-code execution.

## Subsequent functional priorities

These priorities are recommendations from the default selector gaps and documented limits, not completed implementation claims.

| Priority | Missing default behavior | Starting point and remaining work |
| --- | --- | --- |
| Process-owned VM, heap and TLS | brk12, arch_prctl158, general executable/file mappings | Current mmap/mprotect/munmap cover bounded anonymous memory; add process ownership, heap evolution, mapping lifetime and real TLS context. |
| Creation, wait and scheduling | clone/fork/vfork, wait4/waitid, signals, synchronization | Existing bounded two-slot lifecycle and three-task timer prototypes need integration with owned mm/kernel stacks/FDs/credentials/TLS/full saved state. Exit must notify waiters instead of permanently halting the sole boot process. |
| Namespace and persistence | getdents64, mkdir, rename, unlink, mount, fsync | Current readonly ext2 import and native block/flush components do not establish mutable namespaces, filesystem writeback or crash durability. |
| Sockets and readiness | socket/connect/accept, poll/epoll, blocking network IO | Existing packet/TCP/device-worker components need typed FD lifetime, queues, task block/wake, clocks and actual syscall integration. |

Relevant bounded contracts are [process](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/disk-init-process.md), [anonymous VM](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/native-disk-init-anon-runtime.md), [readonly ext2](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/ext2-readonly.md), [task lifecycle](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/x86-task-lifecycle.md) and [three-task preemption](https://github.com/TrillionniumFoundation/HeptaKernel/blob/8dc5eecc0512fbf21216704b873eb7ad49f18e7c/docs/x86-native-three-task-preemption.md). Regular-file NONBLOCK flags do not implement sockets, pipes, terminals, asynchronous IO or scheduling.

Architecture coverage, device families, security policy/isolation, concurrency, full UAPI, upstream suites and whole-system workloads remain open after these milestones. The 17-gate completion rule is unchanged.

## Timed CI observation

At **2026-12-14T13:05:34Z**, [candidate96 run49278690906 / job151615520461](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906/job/151615520461) was genuinely in progress. Step27, the pinned Linux descriptor reference, had passed. Integrated runtime step28 had run since12:35:37Z; steps29, 30 and upload31 were pending. This is a frozen observation, not a prediction of the eventual result. The interrupted local executor build supplies no image qualification and is not combined with CI. No completed candidate96 PASS was observed at that timestamp.

Full Linux acceptance remains **HOLD**.
