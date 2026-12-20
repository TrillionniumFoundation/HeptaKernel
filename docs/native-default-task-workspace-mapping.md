# Ordinary workspace mapping data for both task domains

Status: **AUTHORED, UNQUALIFIED**. This increment defines a normal-buffer HIA producer and checker for a separately versioned page-table data proposal. No compiler, native gate, native subject, provider or guest has run for this candidate. No CR3 is read or written, no numeric address is dereferenced, and no physical mapping, workspace lease or syscall completion is established.

The source is [default_task_workspace_mapping.hepta](../src/default_task_workspace_mapping.hepta). Its exact source identity is 28913 bytes, SHA-256 `26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476`, Git blob `fd5d4bb9abd5ccb248ef6234b72709ed4fbb819b`. The [ABI](../compatibility/default-task-workspace-mapping-abi.json) is 44219 bytes with SHA-256 `3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f`. The authoring baseline is `1abe7d6c0d5b6e573f9e306b1cb7bdcb53271a24`. All existing production sources remain unchanged.

## The source-level integration boundary

The proposed workspace payload is the one-megabyte physical-number interval **[0x620000,0x720000)**. The existing RAM-admission component checks the larger **[0x61f000,0x721000)** reservation, including both adjacent pages. It reuses the complete original E820 and module-reservation providers. That is an ordinary record condition; it does not prove the actual boot map, create a mapping or grant a lease.

The two unchanged initial-paging checkers require every one of their 3,072 table words to be canonical. Their low page-table entries 32 through 287 are zero. The old loader-alias retirement checker also compares all 3,072 words and requires an expected-zero word to be entirely zero. Consequently, a table with workspace leaves cannot continue to claim either old whole-table contract.

This new component preserves both original 24,704-byte initial images, including their complete 128-byte receipts, as read-only inputs. It emits two complete 24,576-byte table bodies under a different data-record format. It does not attach the old initial-paging receipt to a changed table. The new record is a conditional, initial-phase description, not an installed table or a hardware completion receipt.

A future runtime must resolve the retirement boundary explicitly. Applying the proposal before the unchanged retirement checker would make that checker refuse. Applying the initial-phase proposal after retirement would restore the five initial loader aliases, which is also not authorized. This increment neither changes that checker nor claims a valid live installation sequence.

## Public entries and legitimate allocations

| Entry | Public views | Result |
| --- | --- | --- |
| `native_default_task_workspace_mapping_prepare` | input read221696, record mut271104, ramwork mut24576 | full u64 status |
| `native_default_task_workspace_mapping_check` | input read221696, record read271104, ramwork mut24576 | full u64 status |

Each entry uses exactly six ordinary ABI words. All three declared lengths are checked before any payload access. Every declared view must have complete legitimate backing, including a deliberately wrong length in a later normal-buffer case. The two mutable roots of prepare must be exclusively owned, disjoint from one another and disjoint from the input. Check owns only its RAM-recomputation scratch; its input and record remain read-only.

The three view extents sum to 517,376 bytes. This is a source-level argument inventory, not a successful resident allocation or a lifetime-reuse proof. The packed input contains ordinary complete copies or bound views of records; it is not a second grant of their physical resources. A caller must independently bind those bytes to protected boot and task-domain state and provide actual storage.

Physical base values in the packet are serialized integers. The module has no pointer extraction, privileged operation, physical-memory operation or native address-space switch. In particular, the host address of the generated record must never be treated as a CR3 value.

## Complete input packet

There is no partial or hash-only input snapshot. The entire packet has the following fixed, contiguous layout.

| Input region | Offset | Bytes | End |
| --- | ---: | ---: | ---: |
| Complete boot record | 0 | 16,384 | 16,384 |
| Complete admitted workspace RAM record | 16,384 | 24,576 | 40,960 |
| Task 0 config | 40,960 | 64 | 41,024 |
| Task 0 context prefix | 41,024 | 65,600 | 106,624 |
| Task 0 original initial image | 106,624 | 24,704 | 131,328 |
| Task 1 config | 131,328 | 64 | 131,392 |
| Task 1 context prefix | 131,392 | 65,600 | 196,992 |
| Task 1 original initial image | 196,992 | 24,704 | 221,696 |

Each context prefix retains the exact original domain-owner slices: current owner at context offset 4096 for 4640 bytes and immutable domain at context offset 40960 for 16384 bytes. The original initial-paging checker requires generation one, no anonymous slots, complete current metadata equal to the domain claimed snapshot, the exact config, all 3,072 table words and the entire 128-byte receipt. The domain role order remains code, stack, data0, data1, data2, data3.

Neither a live anonymous state nor hardware-modified accessed/dirty bits are accepted as an initial image. The new component never substitutes a scalar generation or a copied magic for the whole original checker.

The boot packet used for RAM admission and the domains' original paired-pool provenance still require a protected common source. Two structurally accepted domain records and a structurally accepted RAM record do not, by themselves, authenticate that common boot source or the current task.

## Exact admission and first refusal

Both public entries run the same ordered preflight.

1. Require the three exact public view lengths.
2. Invoke the whole original initial-paging checker for task 0.
3. Invoke the same whole original checker for task 1.
4. Require config slot 0 in the first packet, slot 1 in the second packet, the same resident-end number, and all sixteen cross-task resource interval pairs to be disjoint.
5. Invoke the whole original workspace RAM checker with the complete boot record, complete retained RAM record and the separately owned 24,576-byte scratch.

Every phase first tests whether the preceding full-u64 status is zero. A nonzero status is returned exactly, and that phase performs no borrow, payload read, import or write. The public pipeline therefore preserves the first refusal even though later guarded helpers return that same status.

The original RAM checker performs its own exact header, complete 16,384-byte boot snapshot, original E820-before-module calls, full-u32 provider/reply checks and complete 24,576-byte independent recomputation. This mapping module does not introduce a replacement provider or infer RAM admission from a READY scalar.

The cross-task resource checks use the following full extents. Both original paging checkers already enforce alignment, nonwrapping extent, the finite resident envelope and all six within-task pairs.

| Config offset | Resource | Bytes per task |
| --- | --- | ---: |
| 24 | Paging image, including its receipt | 24,704 |
| 32 | Private copy window | 8,192 |
| 40 | Private guard backing | 4,096 |
| 48 | Complete task context | 122,880 |

The consumed context prefix is only 65,600 bytes, but excluding merely that prefix would be insufficient. The new cross-task loop compares all 4 by 4 full numeric extents. It consequently rejects identical declared paging roots and any overlap with the other task's context, copy area or guard. It does not prove the real pointer-to-physical binding, exclusion from executable text, descriptors, protected authority or the four actual stack banks.

All statuses are full u64 values. Local shape or pair mismatch returns -22. A checked-record header or table mismatch returns -5. A complete snapshot mismatch after matching the header returns -11. Every imported refusal, including the initial-only or RAM-provider refusals, is forwarded without truncation or remapping. A valid config change can first mismatch a derived header word, so not every changed input is promised the snapshot-specific -11 result.

## Complete output and table relation

The output record is exactly 271,104 bytes.

| Output region | Offset | Bytes | End |
| --- | ---: | ---: | ---: |
| New versioned header | 0 | 256 | 256 |
| Complete original input snapshot | 256 | 221,696 | 221,952 |
| Task 0 complete table data | 221,952 | 24,576 | 246,528 |
| Task 1 complete table data | 246,528 | 24,576 | 271,104 |

For each task, let `i` be a global word index from 0 through 3071. The generated word is:

- For 1568 <= i < 1824, `(0x620000 + (i - 1568) * 4096) | 0x8000000000000003`.
- For every other index, the exact same word of that task's admitted original image.

This replaces only the 256 unused low-PT leaves. All 2,816 other words per task are retained, including all 17 original patches, every parent, every user code/stack/data leaf, both copy leaves, the five initial loader aliases, the original supervisor guard mapping and every absent entry outside the workspace interval. Both complete output bodies contain 6,144 words.

The new leaf flags are present, writable, supervisor-only and NX. Accessed, dirty, user and global bits are not added. The checker does not normalize any bit. These are canonical data encodings; this component does not inspect CPU mode or demonstrate that a real processor enforces those permissions.

| Region | Low-PT indices | Global words | Data relation |
| --- | --- | --- | --- |
| Existing copy window | 0..1 | 1536..1537 | Unchanged |
| Existing loader aliases | 16..20 | 1552..1556 | Unchanged |
| Lower workspace guard | 31 | 1567 | Remains exactly zero |
| Workspace payload | 32..287 | 1568..1823 | 256 supervisor RW/NX identity leaves |
| Upper workspace guard | 288 | 1824 | Remains exactly zero |
| Existing supervisor guard leaf | 511 | 2047 | Unchanged |

The higher supervisor alias uses the same admitted PDPT and low PT, so the data relation applies through that alias as well. This does not assert an installed guard, eliminate the retained broad supervisor mappings or establish general W^X.

Both proposed task tables map the same workspace payload numbers. This is intentional shared supervisor scratch, not a grant of two concurrent mutable leases. Current-task selection, IF discipline, scheduler/interrupt exclusion and the actual workspace lifetime remain external obligations.

The parent entries retain the original config offset 24 table-base numbers. This is a proposal for those independently bound targets, not a relocation of a table to the record's storage address. A future publisher must bind the actual destination roots and compare the original snapshot at the correct phase.

## Header and complete verification

The new magic is `HKDWMP01`, full-u64 value 3544421199847377736. It identifies this ordinary data format only. Header words bind version, complete input/output extents, both tasks, six tables and 3,072 words per task, 256 new leaves, payload and guard limits, exact leaf flags, snapshot and table offsets, both declared target-root numbers, common resident end, original image/receipt extents, RAM-record extent and low-PT index limits.

The remaining header fields are fixed zero: actual table installations, CR3 writes, TLB invalidations, lease grant, physical zero completion, commit authorization, physical-root qualification and reserved space. There is no READY or installation-permission field. These zeros describe the limited ordinary operation, not observed hardware history.

Prepare clears its entire private output only after all admissions succeed. It then copies the entire input, constructs both entire table bodies, writes header words 1 through 31 and writes the new magic last. No import or normal fallible status branch occurs after the first record write. The source store order is not an atomic or release-publication proof.

A successful check independently repeats the complete admission, compares all 32 expected header words, compares every one of the 221,696 snapshot bytes and compares every expected word in both complete table bodies. It has no second full-output work buffer and does not trust a checksum of the tables. Its expected-word relation is evaluated from the newly admitted original input.

Prepare preserves the old record on a normal refusal. That old record may still contain a magic from an earlier successful preparation; a failed current call does not validate it. Check preserves its input and record on every result. The RAM scratch may hold partial or complete effects of the unchanged RAM checker, including on a later header, snapshot or table refusal. A future host harness must retain and compare all those actual scratch bytes, allocation tails and guards instead of resetting them from a prediction.

## Legacy boot custody and current relative layout

The original boot source is retained byte for byte as `tests/fixtures/default_task_workspace_mapping_legacy_boot.S`, Git blob `7dcfd793a41b2e38124c90465fe9b33c8c6fb9e6`. The current source at integration base `8fe520a1fef47ea555f0f1c2eceb84519ceb63ef` is separately fixed to blob `4633aec69979a26169df253ffceddad991c1f3f3`. The linker remains the original complete blob `8a90a4e4c3e85fb276b1ceeadb2f83df8425ab60`. The ABI's `unchanged_old_contracts.boot_source` and its old 110/21 counts describe the immutable legacy baseline; `boot_source_compatibility` is the mandatory current compatibility contract. The entire current boot source is not identical to the legacy source.

The legacy .data/.bss tail contains 110 storage/alignment directives and 21 data-layout assertions. Current main contains 111 directives and 23 assertions: it places the 16-byte descriptor observation immediately after the original IDT/TSS root, keeps the former observation slot as `descriptor_state_reserved`, and adds two assertions for the 4200/4216-byte offsets. Every original assertion remains literal, including the 512-byte exec-fetch composite, 40960-byte VM prefix, metadata/book adjacency, retained PMM at 40960, paging header at 53248, retained claim at 53312, VFS start 65600, complete 122880-byte context, original startup 88/152-byte extents, 488-byte ELF-page workspace and 32-byte memory-start observation root. This integration does not change either boot source or the linker.

The binder fixes both complete source identities, requires exactly two reversible substitutions, and compares the entire resulting data tail through EOF with the legacy tail. It also compares every .set/.equ definition, including DISK and DISK_BYTES before the data section. The native build must independently assemble both sources without linking or executing them, compare all .data bytes and all 17 relocation targets/addends, and compare every named .data/.bss symbol after the explicit descriptor-slot correspondence. Section sizes, alignment, all absolute symbols and all four stack boundaries must agree. Six source controls and five parsed-object controls must reject altered facts. This relative relocatable-object proof does not establish whole-image placement, resident fit, runtime behavior or physical ownership.

At the linker's minimum writable floor 0x400000, hosted source arithmetic places the aligned old end at 0x4d2000, using 860,160 bytes. The linker's 0x5df000 ceiling leaves 1,101,824 bytes; the stricter original observer requires an aligned end below that ceiling, leaving 1,097,728 bytes. Adding another 122,880-byte context and a 1,048,576-byte validator by simple addition exceeds those limits by 69,632 or 73,728 bytes: 17 or 18 pages. This calculation is conditional source arithmetic, not a new linked-image result. Larger text/rodata placement or other linked roots require the actual final image proof.

The existing snapshot remains the complete 4 MiB at[0x800000,0xc00000), with the original reservation[0x7ff000,0xc01000). No part is reclaimed for the workspace, and its ordinary runtime input remains read-only. The retained supervisor page-table permission bits are not relabelled as a new physical read-only guarantee.

The one-megabyte workspace and its adjacent guard pages fit numerically inside the already split 6..8 MiB interval and below the snapshot reservation. They do not overlap the original copy/loader leaves, fixed DMA/device intervals, or the PMM domain window beginning 0xc01000. The original huge mappings for the snapshot, original four stacks and resident-range checks remain unchanged.

The bootstrap still has its original selected single CR3 and default callback. The two candidate config roots are ordinary declarations for the new domain path; this source does not add a second active task, a registry or a context switch.

## Physical zero, selected-task authority and publication stay separate

The original `ac_allocate` remains a per-page sequence: copy complete before-metadata, call the original PMM operation, require its return/reply success, prepare the original zero request, complete the real physical-zero call, retain that page and only then advance to the next page. The new table-data producer neither invokes nor replaces any step.

The original zero implementation still requires IF clear, the original machine mode, full metadata/transition admission, an actual current CR3/identity-parent check and a page in[0xc01000,0x4000000). Its physical writes remain unchanged. Clearing the new ordinary output buffer is not that page-zero operation, and the workspace physical numbers lie outside the old anonymous-page zero interval.

The original publisher still checks IF, current CR3, exact parent relationships and complete relevant table contents before its PDE write and CR3 reload. The original loader retirement still checks its entire 3072-word image before clearing five aliases and publishing its result. Neither implementation is called or weakened here. The real selected task, protected owner and current hardware root must be bound by a future separately reviewed runtime consumer.

## Whole-object composition and fixed qualification

The planned ordinary image retains six complete objects and every export, including unused exports.

| Object | ABI records | External call sites | Retained exports |
| --- | ---: | ---: | ---: |
| New mapping caller | 4 | 3 | 2 |
| Complete workspace RAM caller | 4 | 2 | 2 |
| Complete initial domain paging | 3 | 1 | 2 |
| Complete domain owner | 3 | 0 | 3 |
| Original complete E820 provider | 1 | 0 | 1 |
| Original complete reservation provider | 1 | 0 | 1 |
| Total | 16 | 6 | 11 |

The planned metadata size is 5,312 bytes under the unchanged capacity 24 gate. These are authored inventories, not measured native results. The E820 and reservation sources retain their already defined exact header/export/name adaptation; the original full bodies and resulting complete objects must match their independent references. No provider is replaced by a model, callback or injected checker.

Six local helpers are exact renamed whole bodies: five byte helpers from the unchanged workspace RAM source and the original initial-paging disjointness helper. The ABI records whole original/derived hashes and the exact name substitutions. Twenty-one other functions are new. Hosted JavaScript source inspection checks 27 functions, 153 blocks, 412 instructions, 51 calls and 20 balanced literal loans; all public/internal call and block interfaces stay within six ABI words. This text inspection is not the released HIA compiler, borrow checker or native gate.

Before any native behavior, a strict builder must reproduce the complete original references and compare all final objects, metadata, relocations and loaded-text bindings. Every one of the eleven complete export graphs must satisfy the unchanged bound:

`3 * (8 + complete native export transitive bound) + 4096 <= 65536`.

Previous paging, RAM, owner or VM stack results do not substitute for this new graph. The four eventual full-image banks remain boot 65536, fault 16384, syscall 262144 and IRQ 262144. No capacity or reserve is increased.

A later ordinary independent model/harness should cover both original admission orders, all sixteen cross-task pairs with full receipt/context extents, wrong slot order, all 256 new leaves and both guards, every one of 6,144 output words, full header and snapshot changes, original image/receipt rejection, all unchanged allocation tails, late RAM-scratch effects and retained-root continuity. All roots must have real ordinary allocation backing. Hardware activation, invalid pointers, protected-memory probes or modified native code are outside that campaign.

The candidate supplies a complete ordinary page-table data relation with preserved source custody. Actual storage fit, real boot provenance, two active CR3 roots, loader retirement integration, workspace lease, physical access and full Linux-kernel acceptance remain **HOLD**.
