# First-exec terminal: source and ABI review

Date: 2026-12-31. Status: **SOURCE_ABI_REVIEW_ONLY**.

This review identifies the remaining connection between private exec admission and a first-exec terminal. It changes no source, compiler profile, allowlist, runtime default, graph, or qualification. No compiler, link, test suite, CI, generated subject, guest, or hardware operation was run for this review. Fixed Git sources remained readable after the executor disconnected.

The scope is first exec from the original six-frame bootstrap image. The owner does not support pending replacement of an already committed eight-frame image. The previous 24-object raw stack bound 35,360 and policy requirement 110,176 do not cover any additional producer, terminal, callback route, IRQ nesting, or synchronous fault handler.

## 1. Fixed inputs and outcome

| Input | Source identity / immutable ref |
| --- | --- |
| Current-MM owner | SHA256 `04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb`; recovery `a5fa8ad37c7ed11f6d19f9fa667c0bec7e634487` |
| Current-MM planner | SHA256 `0ed26c28498b989303d5933f4056fdcdfa76be42e33e4e4e1b3a63110f2cd473`; same recovery |
| Old-MM retirement planner | SHA256 `5bbed635c8393b307b17c8386e942f4f2b610cd57b82b575fa7a85cfbaa2b7d9`; recovery `35cbf157ad135fd68c43e29221221aa30455be59` |
| Completed 24-object graph / retained runtime | `340737d68e12e3ce82924e2cf1a9f7837524dbfd` |
| Joint owner/binder/shadow/reserve | `2959f57e9de7ecceca33b4ba2064f63ed3c053a8` |
| Joint live/bound gates | `941097c6a217392a0e264f0f7ab57285caee4ef0` |
| Joined admission | `e1def5f3b58ad8bcf3beb2c29857b4f86b728f4a` |

Complete source/author/ABI bytes were read. The companion manifest records paths, refs, Git blobs and byte lengths. Findings concern this fixed closure, not an assertion that no concurrent branch can contain a later implementation.

**Phase 1 and phase 2 are coherent boundary predicates. They cannot remain valid throughout incremental old-page retirement.** The next consumer needs an exclusive internal transition and a fully prepared committed candidate. Weakening exact ownership counts would conceal that transition.

Other concrete gaps are pending-record production, anonymous-table parent installation, full-width status adaptation, and a legal privileged call route.

## 2. Pending record and the unchanged live gate

The owner record occupies state[6144:6656], hence context[10240:10752]. Its phase is context[10256]. The frozen 24-object caller reserves the new eight pages in context[4096:8192] but does not produce this record.

The joint live gate compares all 122,880 context bytes to packet.before except that sole PMM interval. Thus publishing a pending record into live context and rerunning the old bound gate necessarily changes bytes outside its permitted exception.

A producer should first consume the actual admission return, then build a **private owners candidate**. All eight ordered PAs and arenas must match the same authoritative lease; PML4/PDPT/kernel-PD identities must come from the authenticated old context. READY, a report, a copied lease or a saved zero cannot replace the current return and continuous ownership.

References: [complete live comparison](https://github.com/TrillionniumFoundation/HeptaKernel/blob/941097c6a217392a0e264f0f7ab57285caee4ef0/src/disk_init_exec_joint_live_context_v1.hepta#L301), [owner record/generation](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5fa8ad37c7ed11f6d19f9fa667c0bec7e634487/tools/author_disk_init_current_mm_ownership_v1.py#L127), [retirement entry](https://github.com/TrillionniumFoundation/HeptaKernel/blob/35cbf157ad135fd68c43e29221221aa30455be59/tools/author_disk_init_exec_old_mm_retire_plan_v1.py#L63).

During this review the owner lane reported independent pending-source checkpoint `f18d1b929cebb7f9930f38a7b7e759032d3f8a27`. That development does not modify the frozen 24-object graph or inherit its qualification. Root is also adding a three-descriptor retirement-plan normalizer: recompute through the existing producer, compare all 36,864 bytes, preserve full provider errors. Such comparison can bind one stable snapshot; it does not establish a lock, retire translations, authorize free, or solve the intermediate-state issue below.

## 3. Exact occupancy and generation transition

Let B be the old six, A the old anonymous pages, N the prospective eight, and g the anonymous-book generation. Pending validation makes these owner sets disjoint. For each arena, the source requires:

- Phase 1: free = pages - (|B| + |A| + |N|).
- Phase 2: free = pages - (|A| + |N|).

Bitmap validation and individual allocated-frame checks also apply. The generation rules are phase 1: exec_generation = book_generation + 1; phase 2: book_generation >= exec_generation. The exec generation must be at least 2 and below the all-ones value.

| Transition state | Phase 1 | Phase 2 |
| --- | --- | --- |
| Complete pending record; allocated B+A+N; book at g | Can pass | Fails |
| First old boot page freed, remaining old boot pages allocated | Fails required old-frame presence | Fails exact occupancy |
| Flip to phase 2 before freeing old six | No longer phase 1 | Fails exact occupancy |
| All old pages freed but old book/generation retained | Fails | Fails |
| Allocated N; empty book at g+1; complete phase-two record and publication | No longer pending | Can pass final predicates |

The retirement plan lists all six bootstrap frames and all nonzero anonymous slots, not just old six. Its intended first-exec completion has an empty anonymous book. Later phase-two anonymous allocations are a different state.

This is not an impossible state machine: it requires a private/exclusive internal state. The PMM structural validator can continue to accept staged metadata after each release without pretending that the full current-MM owner is already valid. Run the full owner again only when the final book/record candidate is complete.

References: [generation](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5fa8ad37c7ed11f6d19f9fa667c0bec7e634487/tools/author_disk_init_current_mm_ownership_v1.py#L145), [per-arena counts](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5fa8ad37c7ed11f6d19f9fa667c0bec7e634487/tools/author_disk_init_current_mm_ownership_v1.py#L227), [retirement enumeration](https://github.com/TrillionniumFoundation/HeptaKernel/blob/35cbf157ad135fd68c43e29221221aa30455be59/tools/author_disk_init_exec_old_mm_retire_plan_v1.py#L110).

### Two counters must remain distinct

The MM record derives its generation from the anonymous book at context8208. The exec packet's plan instead calls its field exec_epoch; prepare advances it into context79112 and packet header56. No reviewed source equates these counters. Previous anonymous operations can advance the former independently.

Do not fill the MM record from packet header56 merely because both are described informally as an exec generation. Derive the MM generation from the old book, and retain the packet's separately validated exec-pin update. Sources: [plan header](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/compatibility/disk-init-production-exec-plan-v1-abi.json) and [canonical update](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/tools/author_disk_init_exec_commit_prepare_v1.py#L104).

## 4. Private retirement application can reuse the real PMM provider

The original PMM signature is (readbuf request, mutbuf reply, mutbuf metadata) -> u32: six machine words. A release request is 32 bytes [1, physical_address, 0, 0]. The 24-byte reply contains status, returned address/value and arena. A consumer should require actual return/status zero, the same listed address, the expected arena, one exact bitmap-bit change, and that arena's free count increasing once.

The provider rejects unaligned, reserved, already-free, out-of-arena or invalid-state releases before its commit block. Errors are positive u32 statuses, not Linux errno values. Query [2,0,0,0] returns total free and the all-ones arena sentinel.

A useful next ordinary HIA consumer can validate the full pending snapshots/list, replay every release into **private candidate metadata**, create the final phase-two book/configuration/publication, and invoke the unchanged owner. This is prospective computation, not official live free. Publishing official free pages must remain after actual translation retirement.

References: [request/release logic](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/pmm_multi_arena.hepta#L49) and [bitmap/free update](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/pmm_multi_arena.hepta#L451).

Plan equality cannot certify a hardware event. A supplied boolean or receipt magic cannot stand in for the terminal's ordered execution and exclusive authority.

## 5. Empty anonymous topology must be produced

The fixed joint shadow builder emits PD[0] = new_PT | 7 and explicitly **PD[1] = 0**, with other PD entries zero. The existing physical transfer validates user_PD[1] == selected anonymous table | 7 even when transferring an initial-image page. The table comes from context+32768 or context+36864 according to active.

The runtime lane confirmed its independent current-MM transfer candidate retains this requirement, including with an empty anonymous book. Its planned PD[1]=0 refusal is not a test performed by this review.

An implementable direction is a separate terminal table candidate: preserve the original joint bundle, derive complete PD/PT bytes with one explicitly specified anonymous-parent change, bind the empty kernel-owned table to generation parity, and prove which table is inactive and when it may be cleared. Reusing the existing kernel-owned table pair need not consume a ninth PMM page, but its residency and lifetime must be established.

The derived PD is not byte-identical to the current joint bundle. It needs its own qualification; the original shadow proof does not cover the added parent store. Sources: [shadow contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/2959f57e9de7ecceca33b4ba2064f63ed3c053a8/tools/author_disk_init_exec_shadow_tables_v1.py#L121) and [transfer parents](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/tools/author_disk_init_usercopy_transfer.py#L180).

Committed planner admission also requires publication generation = book generation, active = (generation-1)&1, pristine pool free minus eight minus live anonymous count, and immediate-exec history with last_kind59, empty book, exact exec generation and zero result/range. Merely setting phase2 is insufficient. See [history](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5fa8ad37c7ed11f6d19f9fa667c0bec7e634487/tools/author_disk_init_current_mm_usercopy_plan_v1.py#L73) and [publication derivation](https://github.com/TrillionniumFoundation/HeptaKernel/blob/a5fa8ad37c7ed11f6d19f9fa667c0bec7e634487/tools/author_disk_init_current_mm_usercopy_plan_v1.py#L126).

## 6. Ordered terminal boundaries

1. Consume the actual admission result; privately construct pending owners, retirement plan, complete committed metadata/book/publication, table candidate and return frame.
2. Bind current live context, complete official PMM after bytes, all ordered new frames, retirement snapshots, actual physical roots/topology, and resident code/stack/buffers. Finish all ordinary fallible checks possible before irreversible work.
3. Invoke original joint handoff using the actual pool, official PMM and the same work[0:20480]. It replays the allocator and changes lease[96] from 1 to TERMINAL_OWNED2.
4. Materialize six data pages and two shadow pages under terminal ownership, then perform the precisely defined hardware parent installation.
5. Retire old process translations and obsolete image aliases, including the shared high alias of PDPT[1], before making old frames officially free. Retained supervisor identity mappings require their own kernel-lifetime contract.
6. Publish the prevalidated current-MM configuration, PMM/book/record/publication and permitted FD/pin/NONBLOCK fragments. Preserve immutable pool and historical boot claim.
7. Install the validated 160-byte frame into the actual captured frame last, return the correct callback control status, and preserve the architectural frame-pointer return convention.

Lease phase2 and current-MM phase2 are different fields with different meanings. Handoff is not hardware success. The original abort refuses a terminal-owned lease; it cannot be called after handoff by rewriting phase or consuming a copied phase-one lease. Post-handoff cleanup must be owned by the terminal. A possible pre-publication reclaim needs actual proof that no CPU/DMA mapping or reference was published; after publication, failure cannot resume the old image through ordinary abort.

Source: [handoff/replay/phase store](https://github.com/TrillionniumFoundation/HeptaKernel/blob/2959f57e9de7ecceca33b4ba2064f63ed3c053a8/src/disk_init_exec_joint_frames_v1.hepta#L213).

The existing loader-alias retire is not a general exec terminal. It clears five fixed bootstrap aliases beginning at table offset12416 and reloads CR3. It does not replace the user PD, enumerate old anonymous translations or release PMM frames. The existing anonymous publisher likewise installs only its authenticated anonymous parent. Sources: [alias publish](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_loader_alias_retire.hepta#L23), [five-entry loop](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_loader_alias_retire.hepta#L468), [anonymous publisher](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_anon_publish.hepta#L54).

## 7. Provider and privileged ABI legality

| Boundary | Machine words | Result / effects | Ordinary import |
| --- | ---: | --- | --- |
| Current-MM owner: three read descriptors | 6 | u64, read/trap | Legal exact contract1 |
| Retirement planner: read owners, mutable output | 4 | u64, read/write/trap | Legal |
| Original PMM: read request, mutable reply/metadata | 6 | u32, read/write/trap | Legal |
| Joint handoff: read pool/metadata, mutable lease | 6 | u64, read/write/trap | Legal; caller authority still required |
| Bound gate: status plus two read descriptors | 5 | u64, read/trap | Legal |
| Private return frame: read16, mutable128, mutable160 | 6 | u32, read/write/trap | Legal private buffer operation |
| Joined admission: read raw, mutable context/work | 6 | u64, privilege/read/write/trap, contract4 | Cannot be promoted to ordinary |
| New hardware terminal | Must be specified | Privileged | No existing admission |

A signature (status, read_context, read_workspace, mutable_output) would need **7 words**. The current reader admits at most 6. A three-descriptor helper can instead follow a full-width status check in a joined caller, or a separately designed five-word arrangement can carry an explicit status. Exact output and scratch extents still need independent layout and resource binding; do not invent unused storage in an existing live root.

The unchanged User-view reader permits privilege only for the exact existing imports native_disk_init_usercopy([6,6,7],u64,effects30) and native_disk_init_vm_frame([7,7,7],u32,effects30). Every other import must have no privilege effect and bind to ordinary contract1.

A new terminal needs an explicit versioned privileged source/ABI and mixed binding. It must not be hidden behind an existing symbol or admitted by loosening the old reader. A same-module join is viable only if the selected profile actually supports all required views and hardware operations; this review does not establish that support. Copying the retained private caller remains a source-level route to adding ordinary helpers without a new privileged import.

Reference: [exact terminal allowlist, six-word limit and ordinary binding](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/tools/userviews_contract.py#L25).

## 8. Context fragments, frames and status widths

The packet after-context predates reservation. Copying all 122,880 bytes over live context would overwrite the new PMM allocation and current record. Private prepare permits only these before/after differences:

| Context interval | Bytes |
| --- | ---: |
| [70112,70880) | 768 |
| [79112,79136) | 24 |
| [119040,119104) | 64 |

These FD/pin/NONBLOCK changes are separate from the newly specified current-MM publication. Preserve all other old-context obligations and apply an exact, separately validated current-MM write set. Source: [preservation predicate](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/tools/author_disk_init_exec_commit_prepare_v1.py#L127).

The packet's after-frame is at packet offset390240. The private checks bind RIP/RCX to entry, RSP to the prepared stack, selectors, flags and remaining register values. The ordinary return-frame helper validates geometry/flags before writing private bytes; it does not install a mapping or perform architectural return. Sources: [frame predicate](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/tools/author_disk_init_exec_commit_prepare_v1.py#L139), [private frame writer](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_exec_commit_frame_v1.hepta#L43).

The existing bridge returns **u32**. Callback dispatch intentionally examines its low32: zero means finish and 16 means process exit. New admission returns **u64**. Feeding that return directly into the old convention could turn a nonzero value whose low32 are zero into normal finish. This is an integration hazard, not a defect claim against the original u32 provider.

The new route must check complete admission/terminal status first. User raw.RAX, kernel callback status, and the captured-frame pointer are distinct. A pre-publication error may become a syscall errno only through an explicit error-frame path that preserves the old image. A post-publication failure cannot use that path.

Sources: [callback classification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_callback_dispatch.hepta#L5), [actual callback and pointer restoration](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/arch/x86_64/disk_init_callback_dispatch_boot.S#L379).

## 9. Post-exec consumers remain a separate integration

The retained callback still calls native_disk_init_usercopy_frame(raw160,user4096,context122880). Its legacy path borrows context81920 and calls the original VM frame. That frame routes mmap/mprotect/munmap into the old anonymous coordinator.

The old coordinator calls native_disk_init_anon_ownership with a **4640-byte** owner state, checks old configuration/publication, and writes the old publication magic. The new owner requires **8192 bytes** and a current record. Replacing a provider name without changing the exact views and invariants is invalid.

References: [legacy route](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_usercopy_frame.hepta#L359), [VM route](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/tools/author_disk_init_vm_frame.py#L40), [old owner loans](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_anon_coordinator.hepta#L644), [old commit](https://github.com/TrillionniumFoundation/HeptaKernel/blob/340737d68e12e3ce82924e2cf1a9f7837524dbfd/src/disk_init_anon_coordinator.hepta#L1652).

The runtime lane owns the separate current-MM transfer candidate. This review does not edit it or claim its qualification. Usercopy routing, current-MM anonymous transactions and repeated exec need their own integration; a first frame return alone does not establish these behaviors.

## 10. Implementable split and remaining limits

The following are proposed responsibilities, not claims of completed modules:

| Boundary | Smallest useful responsibility |
| --- | --- |
| Private pending-MM producer | Ordered phase-one record from the same lease/context; unchanged current-owner validation; no live record write |
| Retirement-plan normalizer | Recompute through original producer and compare the entire plan against one stable owner snapshot |
| Private retirement application | Original PMM releases into candidate metadata; complete phase-two book/config/publication; final unchanged owner check |
| Terminal table candidate | Explicit empty-anonymous-parent derivation and parity, while preserving the original bound bundle |
| Privileged terminal | Actual handoff, materialization, parent installation, translation retirement, post-handoff lifetime, official commit |
| Callback/current-MM route | Full-width decisions, error-frame versus success-frame publication, exact status/pointer conventions and new consumers |

The first ordinary boundaries can be implemented independently before any hardware campaign. The root's normalization work addresses canonical plan consumption; it does not provide lock/TOCTOU protection or make every intermediate PMM free a valid phase boundary. The pending source reported during review is progress toward the first row, not inherited whole-graph or runtime proof.

A legal future helper must bind caller-owned storage, exact disjoint subviews and all live loans; preserve current full-width results; keep snapshots as comparison data; and leave the authoritative lease with exactly one owner through every refusal. A larger terminal candidate/root requires explicit extent/resource analysis rather than silently enlarging an existing ABI.

This review leaves live physical provenance, CPU/DMA/async exclusion, new privileged binding, actual translation retirement, full terminal/callback stack, post-handoff recovery and runtime adoption open. No old failure or unknown execution was relabeled. The terminal blocker is identified in implementable pieces, not declared closed.
