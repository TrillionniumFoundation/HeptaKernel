# Versioned default-task initial domain paging

Status: **authored source and ABI only**. This checkpoint has not been compiled, linked, loaded, or called. It does not activate a page table, read a physical page, enter a guest, or qualify default VM/usercopy. The source is `src/default_task_domain_paging.hepta`; the complete machine-readable contract and exact source/helper identities are in `compatibility/default-task-domain-paging-abi.json`.

The earlier paired-pool producer has an actual separate compile-only result at `50d0e1db2e7ef2bebd3759b96257f81c3a5810ee`. That result does not qualify this new caller or its imported domain-owner object. The new domain-owner source is frozen at `0537923058b8f69cf1c60752f74c8ba3b983dfc1`; its own qualification remains a separately recorded prerequisite. No compiler output or native stack bound is invented here.

## The concrete consumer boundary

The original `native_disk_init_user_paging` accepts a 320-byte request containing an HKUSR001 claim. Its validator requires the old complete physical window and the old role order: stack, code, then four data pages. A paired domain has a narrower fixed window and the role order code, stack, then four data pages. Giving that new record the old magic would violate the existing contract.

This component supplies a distinct initial-table consumer. It retains the original virtual layout, consumes a genuine HKDDOM01 domain through the complete new owner checker, and constructs the complete six-page table image. It does not synthesize an HKUSR001 claim or modify the old paging, claim, anonymous-owner, VM, or usercopy sources.

The phase is deliberately **initial construction**. The complete current owner must have generation 1, an empty 64-slot anonymous book, and metadata byte-identical to the domain's claimed initial metadata. Thus the occupied domain set is exactly its six retained initial pages. A live owner with anonymous pages is rejected, even if those pages would happen not to affect a chosen table entry. Supporting live mappings requires a later versioned update/retirement consumer.

## Public ABI and unchanged dependency

```text
native_default_task_domain_paging_init(
    config: readbuf[64],
    context: readbuf[65600],
    image: mutbuf[24704]) -> u64

native_default_task_domain_paging_check(
    config: readbuf[64],
    context: readbuf[65600],
    image: readbuf[24704]) -> u64
```

Both entries fit six native ABI words. All three lengths are checked before payload access. Init has ordinary read/write/trap effects; check has read/trap effects. There are no raw addresses extracted from buffers, privilege effects, or privileged instructions.

A single static external call site invokes:

```text
native_default_task_domain_owner_check(
    domain: readbuf[16384],
    owner: readbuf[4640]) -> u64
```

Both entries reach that site through the same admission helper. The source borrows the two disjoint readonly views below, calls the complete original owner checker, ends both loans, and only then reads the parent context again. The provider's full u64 return is forwarded unchanged on refusal.

The planned closed native graph is two complete objects, six ABI records, and one external relative call relocation under the unchanged capacity-24 native gate. All three exports and the whole text of the domain-owner object must be preserved, not just the imported symbol. These numbers are authored expectations, pending actual compilation and admission.

Six helper bodies from the fixed original `disk_init_user_paging.hepta` are retained by exact definition/call renaming: word read, mutable word read, word write, aligned extent, disjoint extent, and the baseline table-word generator. Their full original and derived hashes are in the ABI. The original public paging object is not being relabelled or replaced; the new construction, admission, and complete-image checker are explicit new functions.

## Context and domain provenance

The readonly context is the existing prefix ending at the VFS boundary:

| Context interval | Meaning |
|---|---|
| [4096, 8736) | Complete current 4640-byte logical owner |
| [40960, 57344) | Complete 16384-byte immutable paired domain |
| [50048, 54144) | Domain's retained claimed metadata |
| [41088, 41136) | Six initial physical-address values in code/stack/data order |
| [8208, 8216) | Current owner generation |
| [8224, 8736) | All 64 anonymous owner slots |
| 65600 | Existing following VFS offset; no bytes at or after it are read |

Every byte of the full context input is preserved. The full physical context allocation remains 122880 bytes, so configuration exclusion uses that entire allocation rather than only the passed prefix.

The domain must be the protected subview, or an exact bound copy, of the already admitted complete pair. Before using this consumer, the caller must retain the complete original pair identity, a successful paired-pool initialization, and a successful full paired-pool recomputation against the current admitted boot16384. The private current owner must come from the corresponding admitted owner initialization and remain unchanged during this operation.

This component does not rerun firmware-map discovery, first-fit allocation, boot-snapshot freshness, or the full 49408-byte pair comparison. It cannot authenticate those facts from a magic word or from a physical-address scalar. The old whole-domain and bitmap checks still run through the imported owner object; external immutable provenance and unique bootstrap authority remain mandatory.

Recomputing identical metadata into another buffer is not a second grant of live physical ownership. A domain slot is not a PID, task incarnation, active CR3, or scheduler identity.

## Configuration and actual extent checks

All eight words of the 64-byte config have defined meanings:

| Offset | Value |
|---:|---|
| 0 | Version 1 |
| 8 | Resident start, exactly 0x100000 |
| 16 | Actual page-aligned resident end, greater than 0x100000 and at most 0x5df000 |
| 24 | Page-aligned physical base of the complete paging image |
| 32 | Page-aligned physical base of this task's private 8192-byte copy area |
| 40 | Page-aligned physical base of a private 4096-byte guard page |
| 48 | Page-aligned physical base of the complete 122880-byte context |
| 56 | Domain slot 0 or 1 |

The image extent is **24704 bytes**, including the 128-byte receipt after the six tables. All four extents must be inside the resident interval, must not wrap, and must pass all six pairwise non-overlap checks. The selected slot must then match the validated domain.

The receipt therefore cannot accidentally fall into the copy area, guard, or context while only the first 24576 table bytes pass exclusion. Bases remain page-aligned; the image's final 128 bytes occupy part of its seventh physical page. Reservation of that backing and any remaining page bytes is a later physical-layout responsibility.

These checks compare ordinary scalar data. They do not prove that the actual HIA root pointer denotes the supplied physical base, that memory is mapped, or that it was uniquely reserved. The actual full context/paging/copy/guard roots, immutable config, kernel text, authority, descriptors, boot roots, other task resources, and all four active stacks require an independent complete image binding. This per-domain component does not check cross-task resident-resource exclusion.

The guard's *virtual* address stays 0x7ff000. Its physical backing is explicitly supplied and must lie in the checked resident interval. It is not silently borrowed from the old fixed 0x7ff000 physical backing or an unrelated APIC window. No guest guard access or intentional fault is part of this component.

## Complete table construction

The first 24576 image bytes contain six consecutive 4096-byte pages:

1. PML4;
2. PDPT;
3. low page directory;
4. split page table covering virtual 6 MiB through 8 MiB;
5. user page directory at virtual 1 GiB;
6. user page table.

The original baseline generator is used for every table index. It retains the original broad supervisor huge-page identity mapping and supervisor higher alias. The new generator then defines the same 17 mapping replacements, using explicit new domain roles and config bases:

| Mapping | Flat table index | Physical source | Leaf permission bits |
|---|---:|---|---|
| User code at 0x40000000 | 2560 | Domain role 0 | Present, user, read/execute |
| User stack at 0x40002000 | 2562 | Domain role 1 | Present, user, write, NX |
| Four user data pages at 0x40004000..0x40007000 | 2564..2567 | Domain roles 2..5 | Present, user, write, NX |
| Loader aliases at 0x610000..0x614000 | 1552..1556 | Code, then data0..data3; stack skipped | Present, supervisor, write, NX |
| Copy pages at 0x600000 and 0x601000 | 1536..1537 | Config copy base and base+4096 | Present, user, write, NX |
| Supervisor guard at 0x7ff000 | 2047 | Config guard base | Present, supervisor, write, NX |
| User directory/table pointers | 513 and 2048 | Image base+16384 and base+20480 | Present, user, write |
| Split low-table pointer | 1027 | Image base+12288 | Present, user, write |

All remaining words are generated from the retained baseline, including all absent entries and guard gaps. The code/stack reversal is performed explicitly at the domain-address lookup; the old claim layout is never assumed.

This is not a claim of a hardened global kernel W^X mapping. It preserves the original broad supervisor identity/alias design. Enabling NX, write protection, CR3, TLB behavior, user entry, and removal of temporary loader aliases remain separate privileged and lifetime obligations.

Init requires every one of the 24704 output bytes to be zero. It writes all 3072 canonical table words, then receipt words 1 through 15, then the receipt magic last. After the first write, no external provider or fallible status branch remains. This describes sequential ordinary byte operations, not atomic or release publication, and assumes the declared legitimate root allocations.

## New receipt and strict checker

The 128-byte receipt begins at image offset 24576:

| Receipt offset | Word |
|---:|---|
| 0 | HKDPAGE1 magic, written last |
| 8 | Version 1 |
| 16 | Complete image size 24704 |
| 24 | Selected domain slot |
| 32 | Initial owner generation, exactly 1 |
| 40 | Initial frame count 6 |
| 48 | Mapping replacement count 17 |
| 56 | Reserved zero; not a physical activation-state witness |
| 64..127 | All 64 original config bytes, unchanged |

A ready receipt means only that a canonical private image was constructed. It does not prove physical ownership, an inactive root, successful activation, or that a parent/child task can resume.

The readonly checker repeats the same config, complete owner, slot, and initial-only admission. It compares all 16 receipt words against the current inputs and all 3072 table words against the complete expected image. There is no accessed/dirty masking or permission relaxation. It is a canonical preactivation checker; hardware-modified live tables require a different explicitly versioned checker.

The complete config snapshot makes even otherwise harmless config changes visible to the image comparison. Immutable whole-pair/boot provenance and current private-root identity are still external requirements; the receipt is not a substitute for them.

## Refusal order and scope

All refusal returns are full-width u64 values. These are component statuses, not newly qualified Linux syscall behavior.

| Condition | Return |
|---|---:|
| Any root shape or config admission fails | -22 |
| Original owner checker refuses | Its complete u64 result, unchanged |
| Slot differs or owner is not exactly the initial stage | -95 |
| Init image contains any nonzero byte | -16 |
| Check receipt or any table word differs | -5 |
| Complete operation succeeds | 0 |

The exact order is shape, config, imported owner, initial-stage scope, then image checks. Shape or config refusal performs no import. Once config passes, a public entry invokes the original owner checker once, including image-busy or mismatch cases. Every init refusal precedes its first image write and preserves all roots. Check never writes any root. A failed check does not authorize use of an older receipt.

## Required independent qualification and remaining integration

A future strict builder must reproduce the released ordinary compiler inputs, double-compile both complete objects with empty PATH, verify the unchanged original capacity-24 gate result, bind the complete object/text/ABI metadata and relocation, and measure both new export call graphs against the unchanged 65536-byte policy:

```text
3 * (8 + complete native export transitive bound) + 4096 <= 65536
```

The new caller's added frame cost must be measured. Neither the paired-pool producer's measured bound nor the owner component's separate bound is a substitute for the combined graph. Whole-image boot, fault, syscall, and IRQ bounds remain separate.

A future ordinary host campaign can compare every image byte, every unchanged context/config byte, allocation tails and guards, exact full-u64 statuses, both domain role layouts, legitimate extent boundaries and overlaps represented as scalar data, initial-only refusals, complete config snapshots, and readonly replay. Every declared buffer must have a sufficient real allocation. Returned/configured physical-address values stay data and must never be dereferenced as host pointers. No protected-memory, deliberate-fault, invalid-pointer, privileged-host, or changed-machine-code execution is authorized by this checkpoint.

The next integration dependencies remain explicit: separately versioned paging activation transport and receipts; new domain-aware ac_config/ac_state; VM allocation/shadow/update owners; the usercopy embedded ownership contract and privileged transport; unique physical bootstrap admission and complete cross-task resources; actual selected-task CR3/TSS/GS provenance; and all four final-image stack proofs. The old providers and all their stricter original admission rules remain unchanged.

Full Linux kernel replacement, default VM/usercopy, task switching, default wait/exit, and live anonymous mappings remain **HOLD** for this new component.
