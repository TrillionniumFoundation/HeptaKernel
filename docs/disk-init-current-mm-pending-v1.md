# First-exec current-MM pending data, version 1

`native_disk_init_current_mm_pending_v1(current_admission_status:u64, context:readbuf[122880], workspace:mutbuf[522800]) -> u64` constructs a private phase-1 current-MM candidate. The ABI uses five machine words. It has two actual ordinary imports: the complete joint bound-context gate and the unchanged current-MM ownership validator.

This module does not install a live record, allocate or release a page, consume a lease, access physical memory, alter page tables or complete exec. The PMM and book copies in its output are comparison data. They confer no allocation, release or duplicated-lease rights.

## Concrete regions

| Allocation | Range | Meaning |
| --- | --- | --- |
| workspace | [0,20480) | Only authoritative eight-frame lease; unchanged |
| workspace | [0,65536) | Existing joint bundle; unchanged |
| workspace | [65536,65600) | Existing HKXTC001 observation; unchanged |
| workspace | [65600,73792) | New 8192-byte candidate |
| workspace | [73792,81984) | Private staging, zero after every completed result |
| workspace | [132096,522800) | Original private prepare packet; unchanged |
| context | [4096,8192) | Current official PMM; read-only |
| context | [8192,8736) | Current anonymous book; read-only |
| context | [10240,10752) | Original unused current-MM record; must be entirely zero |
| context | [40960,53248) | Complete immutable pool |
| context | [53312,65600) | Complete original boot claim |

The candidate has the original 8192-byte current-owner state layout. Its 512-byte HKXMM001/v1 record is at candidate offset 6144, absolute workspace [71744,72256). It records phase 1, eight frames, six user frames, two table frames and purpose 4. The frame order is stack, code, data0 through data3, user PD, user PT. PAs and arena indices come from the actual unique lease. PML4, PDPT and kernel-PD identities come from the admitted context.

The candidate generation is the current anonymous-book generation plus one. An explicit range check prevents overflow and excludes a reserved terminal generation. The whole original 8192-byte state is copied before the previously unused record is populated, so opaque bytes outside that record are preserved.

## Exact order and failure handling

The entry first checks both descriptor extents. Invalid extents return full-u64 -22 without any payload access or write; an existing out-of-bounds output cannot safely be retired.

For accepted extents it clears the complete 16384-byte candidate/staging region, then consumes the actual current admission status. Every nonzero u64 is forwarded unchanged, including positive high-bit-width errors; no provider is called on that path.

A zero current status is passed to the actual complete joint bound gate on the same full context and workspace. Its full workspace read loan ends before any staging write. A nonzero provider result is forwarded with both output regions still zero.

The constructor then requires HKVMC001 version 1, a completely zero original current-MM record, and a safe anonymous generation. A nonzero old record returns -16; this version does not implement repeated exec over a committed eight-frame MM.

It copies the real current state and lease roles into private staging and invokes the unchanged `native_disk_init_current_mm_ownership_v1` with the complete pool, original boot claim and staged 8192-byte state. That real provider checks the exact old six plus anonymous plus new eight owner set, including distinct frames, arena membership, allocated bits, current counts, historical claim, book and generation. All three read loans end before publication or clearing.

A provider refusal clears the entire candidate and staging region and returns the complete original u64 result. Success copies every candidate byte except record magic, clears all staging, then writes the candidate HKXMM001 magic last. No write occurs outside the two declared workspace regions. No input, receipt, observation or official metadata is changed.

## Composition obligations

The scalar must be the current return from the actual private admission call on these same allocations. The caller must retain stable resident disjoint roots and one continuous exclusive, nonreentrant ownership interval. Copied receipt bytes are never additional leases. A copied candidate is never an authority to free frames.

If this constructor refuses, the real caller still owns the original private lease. Abandoning exec requires that caller's original abort protocol. This module deliberately performs no ownership transition while building data.

The old bound gate compares all context bytes other than official PMM with the prepare packet's before-state. Therefore this constructor never writes the candidate into live context [10240,10752). A later terminal must separately own the exclusive installation transition and must not invoke that old gate as though live record publication left its before-state invariant intact.

Phase 1 preserves the old anonymous book and only describes pending first-exec ownership. It does not produce the committed phase-2 state. The existing two-page shadow buffer has PD[1] zero; it is not by itself a returnable layout for a current-MM consumer expecting a selected anonymous table. Old-resource settlement, empty anonymous-table clearing, parent installation, generation parity, aliases, TLB invalidation, hardware publication and syscall-frame ownership remain separate terminal obligations.

## Source checkpoint

The generator and its `--check` invocation actually exited zero with empty stderr. The generated HIA is 13482 bytes, SHA-256 `1b1e933a824b1f802a97793682517c37f6c574467d697df230544254cc04f935`. It contains six functions and two ordinary imports. Four complete original joint-owner helpers are copied with exact reversible renames. All source blocks are reachable, block-parameter identities are function-wide unique, and call closure is complete.

The current-MM provider is the unchanged 81592-byte SHA-256 `04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb`. The complete bound provider remains SHA-256 `a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f`. No old source pin, profile, allowlist, default route or stack capacity changes.

At this source checkpoint, compiler, composed source/data and complete linked-graph stack verification are pending. The source ABI intentionally leaves those qualifications false. No native/generated subject, guest, physical-frame execution or CI campaign is authorized by this data module.

```sh
python3 -I -S -B tools/author_disk_init_current_mm_pending_v1.py
python3 -I -S -B tools/author_disk_init_current_mm_pending_v1.py --check
```
