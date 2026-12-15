# Default-task domain VM configuration and state admission

Status: **SOURCE STACK FIX, UNQUALIFIED**. The preceding source (`0502066f2b6c87930b4337fb0b0e3f9d2664c66230e8fcc20ee248575080a269`) reached the native stack gate in [run 49468801983](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49468801983). The init export measured a complete native bound of 20,488 bytes; its external return slot makes 20,496, and `3 * 20,496 + 4,096 = 65,584` exceeds the unchanged 65,536-byte allocation by 48 bytes. That run failed and remains failed. This source revision has not been compiled, stack-measured, loaded, or called. There are no new subject entries, physical page accesses, privileged operations, or guests.

The component establishes the versioned configuration and logical VM state that the new per-task domains require. It reuses the complete initial-paging and domain-owner objects, and carries the existing generation, selected-bank, free-page, and operation-history checks into the new domain layout. It leaves the old single-domain VM and usercopy sources unchanged.

The three public entries operate on owned buffers. Their physical address fields are checked numbers. A successful result does not prove that those numbers name the actual buffers, that a table is installed, or that a task owns a physical allocation. Those facts remain obligations of the future complete runtime image and its protected task authority.

## Shape preflight frame reduction

The init entry now calls `dc_init_shape` before entering its original `paging` block. This private helper contains the original eleven `buffer.len`, constant, comparison and boolean-AND instructions in their original order and returns the same `v13` predicate. It reads no payload and writes no bytes. The public entry contains ten fewer scalar SSA definitions; the exact native frame change is still pending measurement.

The helper returns before the complete paging call begins, so its frame is not simultaneously active with that later provider chain. Every original post-shape init block is byte-identical, including shape refusal, full-width paging refusal forwarding, all-zero-target admission, owner copy, header and state writes, and the two final magic writes. The other thirty-one original function bodies, including all fourteen inherited bodies, are unchanged. There are still three public exports, two imported symbols and three external call sites. The native graph, provider objects, gate, stack formula and allocation are unchanged.

All eight exports must be measured again using the complete newly linked graph. Source instruction counts and the old failing bound do not establish the new bound. No stack capacity, multiplier, reserve or refusal is relaxed by this change.

## Source and complete object composition

The source is [default_task_domain_vm_state.hepta](../src/default_task_domain_vm_state.hepta), with exact bytes and source SHA256 in [the ABI](../compatibility/default-task-domain-vm-state-abi.json). Its only imports are the unchanged `native_default_task_domain_paging_check` and `native_default_task_domain_owner_check`.

The intended native composition retains the complete [domain-paging source](../src/default_task_domain_paging.hepta) and complete [domain-owner source](../src/default_task_domain_owner.hepta), including their unused public exports. It is expected to contain three objects, eleven ordinary ABI records, four external direct-call relocations, and eight exported symbols under the original capacity-24 gate. These are authored inventories until native qualification confirms them. No object hash is invented.

| Object | ABI records | External call sites | Exports retained |
| --- | ---: | ---: | ---: |
| New VM-state caller | 5 | 3 | 3 |
| Whole original domain paging | 3 | 1 | 2 |
| Whole original domain owner | 3 | 0 | 3 |
| Complete graph | 11 | 4 | 8 |

The expected metadata extent is 3,616 bytes: 1,632 for the new caller and 992 for each original object. A strict builder must bind the original admission, actual object bytes, all complete text, all relocation targets, and every original metadata section. Successful structural admission cannot stand in for whole-source or whole-object custody.

The source audit currently covers thirty-three functions, 184 blocks, 767 instructions, 122 source call instructions, and twenty-four literal borrowed views. The audit checks source text signatures, types, declared effects, SSA and disjoint mutable sibling intervals. It is a JavaScript authoring check, not the released HIA compiler or the native gate.

## Public roots and result

| Entry | Roots | Result |
| --- | --- | --- |
| `native_default_task_domain_vm_state_init` | config read64, paging read24704, context mut122880 | full u64 status |
| `native_default_task_domain_vm_state_check` | config read64, context read122880 | full u64 status |
| `native_default_task_domain_vm_state_stage_check` | config read64, context read122880 | full u64 status |

All declared lengths are checked before any payload read or write. The caller must provide complete legitimate allocations for every declared root, including a malformed length used in a future ordinary host case. The mutable context must satisfy the ordinary ownership contract. This module neither extracts addresses from views nor dereferences numeric addresses from config.

Both check entries preserve every byte of every root. Initialization preserves both read-only roots and every context byte outside the explicit publication ranges. All ordinary status refusals precede its first write.

Zero is success. Local refusals are full-u64 encodings of `-EINVAL`, `-EBUSY`, `-EIO`, and `-EOVERFLOW`; their exact values and precedence are recorded in the ABI. An imported check's nonzero u64 result is returned unchanged. There is no u32 truncation or synthetic success conversion.

## Configuration identity and root geometry

The config is exactly the existing initial-paging 64-byte record: version, resident start and end, full paging-image base, copy-window base, guard-page base, complete context base, and domain slot.

The seven configuration helpers are exact renamed bodies from the domain-paging source. They preserve the existing page alignment, finite resident range, nonwrapping extent, and six pairwise-disjoint interval tests. In particular the paging resource is **24,704 bytes**, including its 128-byte receipt. The 24,576-byte table prefix is never substituted for the complete exclusion interval.

| Checked numeric resource | Extent |
| --- | ---: |
| Six paging tables plus receipt | 24,704 |
| Per-task copy window | 8,192 |
| Per-task guard page | 4,096 |
| Complete task context | 122,880 |

These are within the original resident envelope, whose upper bound remains 0x5df000. The full config is represented in the new 256-byte header: all eight input words are checked directly or reconstructed exactly, with an additional explicit equality between config slot and the immutable domain's slot. No config word is ignored.

The header also binds the domain window, metadata used size, arena count, initial free count, fixed capacities, both logical anonymous-bank addresses, and existing user anonymous base 0x40200000. The complete thirty-two-word comparison prevents a valid current owner from being combined with another declared paging/configuration identity.

Actual root pointers and numeric bases still require an independent image binding. This includes all tasks' context, paging, copy and guard allocations, executable text, protected authority, descriptor tables, and all four stacks. The ordinary check does not inspect CR3, TSS, GS/TLS, or real page-table parents.

## Context layout

The complete context remains 122,880 bytes and the VFS prefix still starts at 65,600. A full 16,384-byte immutable domain replaces the old pool/claim interpretation. The old 12,288-byte pool or claim contract must not be applied to these bytes.

| Region | Offset | Bytes | Role here |
| --- | ---: | ---: | --- |
| New configuration | 0 | 256 | Initialized and fully checked |
| New logical VM state | 256 | 128 | Initialized and checked |
| Existing request/reply scratch | 384 | 3,712 | Zero at initialization; otherwise preserved |
| Current owner | 4,096 | 4,640 | Original complete owner admission |
| Current metadata | 4,096 | 4,096 | Included in owner |
| Current anonymous book | 8,192 | 544 | Included in owner |
| Candidate owner | 12,288 | 4,640 | Initial copy; later separate candidate check |
| Candidate metadata | 12,288 | 4,096 | Included in candidate owner |
| Candidate anonymous book | 16,384 | 544 | Included in candidate owner |
| Allocator-before metadata | 20,480 | 4,096 | Preserved workspace |
| Original shadow request space | 24,576 | 5,216 | Preserved workspace |
| Anonymous logical bank 0 | 32,768 | 4,096 | Complete logical table |
| Anonymous logical bank 1 | 36,864 | 4,096 | Complete logical table |
| Immutable domain | 40,960 | 16,384 | Complete original domain check input |
| Domain-to-VFS tail | 57,344 | 8,256 | Preserved |
| VFS and full extended tail | 65,600 | 57,280 | Preserved |

The regions shown as metadata or books are subregions of the corresponding owner, not extra allocations. All other gaps are retained exactly as specified in the ABI. A successful init writes only context[0:384] and context[12288:16928]; it preserves context[384:12288] and context[16928:122880].

The domain's six initial roles remain **code, stack, data0, data1, data2, data3**. They are not reordered into the legacy claim's stack-first format. A page belonging to the other task is never reclassified as anonymous memory in this context.

## Initialization and publication boundary

Initialization first calls the complete initial-paging checker on config, the exact context[0:65600] view, and the complete 24,704-byte image. This retains the initial-six-page contract, generation one, an empty anonymous book, complete metadata equality with the domain's claimed snapshot, all table words, and the complete paging receipt.

Only after that read-only import succeeds does initialization require context[0:4096] and context[8736:40960] to be entirely zero. These ranges cover the new header and state, request/reply scratch, all candidate and intermediate workspaces, and both anonymous table banks. The current owner and immutable domain are admitted separately, rather than erased.

After all refusal points, the source performs these writes in order:

1. Copy the complete current owner from context[4096:8736] to context[12288:16928].
2. Write configuration words one through thirty-one.
3. Write logical state words one through fifteen.
4. Write the logical-state magic.
5. Write the configuration magic.

The state starts at generation one, bank zero, no anonymous pages, and the exact domain's used size, arena count, and remaining free-page count. The initial candidate copy has the same generation one as the current owner; it is **not** a next-generation candidate.

The configuration magic is `HKDVMC01` (3544406906179439432); the state magic is `HKDVMS01` (3544424498365483848). The magics distinguish this layout from the old single-domain configuration. The layout, role, full domain, and complete owner checks remain essential; a magic change alone is not admission.

There are no imports after the first write, and no CR3, PDE, TLB, or physical zeroing operation. The write ordering is a source property. It is not a claim of atomic publication, release synchronization, or host observation of intermediate stores. A serialized bootstrap with no intervening root mutation remains an external precondition.

If the original initial-paging admission succeeds but an initialization target is nonzero, the result is `-EBUSY` without writes. A later-generation owner can be refused earlier by that original initial-paging checker; this does not promise `-EBUSY` for every possible repeated call.

## Current logical state admission

Current admission checks the following in order:

1. Exact public root lengths.
2. The complete original paging-config geometry and disjointness.
3. The complete new domain-owner check for domain16384 and current owner4640.
4. Config slot equality and all thirty-two new header words.
5. The derived complete state invariant.
6. Every word of the selected logical table against the current anonymous book.

The new state checker is derived from the complete original `ac_state`, not a substitute that only checks magic or generation. It preserves generation greater than zero, equality with the current book generation, bank parity, used size, arena count, exact anonymous owner count, remaining free count, commit count, reserved zeros, and the original operation-history conditions.

Its only semantic field adaptations replace the old pool and claim used/arena/free references with the single already-admitted domain's offsets 40, 48, and 64. The five original comparisons remain present, including the original repeated used/arena equalities. The state magic is separately versioned.

The generation-one history requires an empty anonymous book and zero last-result/kind/first/count. Later histories retain the original mmap9, mprotect10 and munmap11 result/range constraints, including the original mprotect partial `-ENOMEM` prefix representation. These fields describe ordinary state consistency; they do not prove that a syscall or a physical operation actually occurred.

The logical-bank check retains the complete original `ac_table_matches`: 512 table words, sixty-four book slots, all trailing entries zero, exact frame and fixed flags, and the original narrowly allowed accessed/dirty/present/write encoding differences. An unowned entry must be entirely zero. A retained owned page may have the original PROT_NONE encoding as data; no protected-memory access is attempted. Write-without-present remains rejected.

Current admission deliberately uses the current-domain owner rather than the initial-only paging check, so legitimate later-generation anonymous ownership is representable. It checks the complete paging configuration but does not read or authenticate the installed physical paging image. The selected bank is a logical state choice until a separately verified runtime binds it to actual hardware.

## Candidate stage admission is not a commit

Stage admission first requires the entire current admission above. It then requires current generation below UINT64_MAX, checks the complete candidate owner with the same immutable domain, requires candidate generation equal to current generation plus one, and checks every word of the opposite logical bank against the candidate book.

Generation exhaustion produces `-EOVERFLOW` before the candidate-owner call. A stage-generation or candidate-table mismatch produces `-EIO`. Every stage result leaves all roots unchanged.

A successful stage check means only that the candidate owner and candidate table are internally consistent under this domain and the next-generation relation. It does **not** validate a requested mmap/munmap/mprotect delta, prove a page was physically zeroed, check a privileged publisher's completion, establish freshness across an external call, or authorize commit. It writes no READY bit.

For example, independently supplied candidate bytes could satisfy this predicate while describing a different admissible ownership set from the requested operation. A future transaction owner must bind the actual request, original current snapshot, exact allocator/book transition, zeroing completion, shadow output, task identity, and commit boundary. It must not treat this check's zero result as that larger authorization.

Current and candidate are alternate representations of the **same** domain. Their copied metadata is not two independent pools and gives no second physical allocation right. The initialized generation-one candidate is intentionally rejected as a next-generation stage until the future transaction producer creates a legitimate generation-two proposal.

## Exact reuse and explicit changes

Twelve helper bodies are preserved by exact definition/call renaming:

- Seven config/geometry helpers from the complete domain-paging source.
- `ac_read`, `ac_write`, `ac_copy`, `ac_table_matches`, and `ac_empty` from the fixed original VM source.

Two additional complete helpers have fully enumerated transforms:

- `ac_state` becomes `dc_state`, with the two old read-only roots consolidated to the admitted domain, five exact used/arena/free offsets updated, and the new magic. Every original generation/bank/history/count condition remains.
- `ac_live_table` becomes read-only `dc_live_table`, with read-only parameter types and calls to the new read-only word helper. Its selected-bank branches and exact book/table ranges remain.

The ABI records full original source identities, complete original and derived function hashes, and every replacement. Function hashes use trimEnd on the whole `fn ... end` body and no other normalization. The nineteen new helpers/public entries are separately hashed. The new read-only word helper is not mislabeled as an unchanged old mutable-view helper.

The original VM source remains SHA256 58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774. Its original exports and privileged call graph remain unchanged. The new component contains no raw pointer, privilege, atomic, physical-memory or register-access operation.

## Source-backed next integration work

The old VM entry routes only low32 syscall9/10/11 to its anonymous-memory path. Its existing ordinary providers already cover the allocator, anonymous book, and shadow table. Rewriting those algorithms is unnecessary.

A future separately versioned ordinary transaction producer can retain those complete providers while binding the new current domain and its exact used-sized metadata view. It must preserve the original first-refusal order, complete u32 provider return and reply checks, allocation/release transitions, book generation changes, and shadow receipt. It must distinguish a candidate stage from committed state.

The physical zero and publication providers remain a separate privileged boundary. The old configuration, fixed window, parent-table checks, active-root assumptions, and usercopy owner's exact admission cannot be bypassed by this ordinary component. They need explicit domain-aware contracts and actual protected current-task/translation evidence before the new states reach a live syscall.

The complete pair must still be bound to the actual admitted boot map and unique bootstrap allocation. A structurally valid copied domain record does not independently reproduce the complete first-fit provenance or grant a second live claim. Later producer inputs need immutable domain identity and no intervening concurrent mutation.

This candidate does not add default mmap/munmap/mprotect support, task switching, fork, general usercopy, resource reclamation, or full Linux compatibility. It removes one configuration/state-layout gap on the path to those consumers; the runtime remains unqualified for this new path.

## Required qualification and fixed budgets

The next strict compile-only builder must reproduce the unchanged released producers, double-compile all three whole objects under empty PATH, run the original capacity-24 gate, bind all text and metadata, and measure every one of the eight complete export graphs. The new subject library must not be loaded or called in that compile-only stage. The original gate's existing native loader is a separate, explicitly reported producer operation.

Every standalone bound must satisfy:

`3 * (8 + complete native export transitive bound) + 4096 <= 65536`.

No prior component's stack value substitutes for that graph measurement. Later full-image proofs must retain boot65536, fault16384, syscall262144 and IRQ262144 with the original multiplier and reserve. Additional caller frames must be measured rather than absorbed into an assumed margin.

A later ordinary host harness should call all three original exports on complete legitimate allocations, compare an independent byte model against every full root and allocation guard, retain actual call/return journals, and reread the complete original objects and loaded text. It should cover initialization publication, every preserved byte, full config/domain identity, later generation/history states, exact current and candidate table relationships, exhausted generations, and every refusal's unchanged roots.

All malformed declared-length cases must have sufficient real backing allocation. Numeric address fixtures stay ordinary numbers and must never be dereferenced as purported physical memory. No deliberate fault, protected-memory probe, invalid pointer, or modified-machine-code execution belongs to this component's campaign.

At this source checkpoint, all compiler, subject, provider, physical and guest counts remain zero. Stage acceptance remains a logical predicate, and the full runtime and full Linux-kernel goal remain pending.
