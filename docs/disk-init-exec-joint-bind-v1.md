# Private joint data-and-shadow binding, version 1

## Scope and calling convention

`native_disk_init_exec_joint_bind_v1` binds the current prepared exec packet to the same unique eight-frame lease created by `native_disk_init_exec_joint_reserve_v1`. It constructs a private terminal plan containing six full data pages and two full shadow page-table pages. It does not write physical frames, edit active page tables, hand off or release a lease, publish context, or return exec success to syscall 59.

The ordinary disjoint ABI is:

```text
native_disk_init_exec_joint_bind_v1(
    prepare_status: u64,
    reserve_status: u64,
    packet: readbuf[390704],
    bundle: mutbuf[65536]
) -> u64
```

Two complete status scalars and two descriptors occupy six machine argument words. Its only external import is the fixed ordinary `native_disk_init_exec_shadow_tables_v1(u64, readbuf[20480], mutbuf[8192]) -> u64`, which occupies five machine words. There is no new privileged import or allowlist change.

Both status scalars must be the actual complete current returns. The packet must be the same stable private allocation written by the current successful prepare. The actual joint reserve must have written directly through this bundle's first 20480 bytes. Copies of those bytes are comparison data and cannot serve as additional leases.

## One authority and eight distinct roles

The entire interval `bundle[0:20480]` is read-only to the binder on every ordinary return path. Its receipt must have magic `HKXJS001`, version 1, count 8, purpose 4 and phase 1 (`PRIVATE_READY`). Physical addresses occupy receipt offsets `128 + 8*i`; arena indices occupy `192 + 8*i`. The binder checks all eight aligned addresses, pairwise distinctness, the bounded physical window, arena indices, current free-count transition and fixed receipt fields.

This is a single allocation transition with one authoritative before/after pair. It is not a composition of independently transferable six-frame and two-frame leases. Phase 2 remains owned by the eventual terminal; it is refused here. The receipt's phase is not a global revocation mechanism for copied phase-1 bytes.

| Lease index | Role | Packet source or generation | Bundle page interval |
| --- | --- | --- | --- |
| 0 | User stack | Packet `[74784:78880]` | `[24576:28672]` |
| 1 | User code | Packet `[49536:53632]` | `[28672:32768]` |
| 2 | User data 0 | Packet `[53632:57728]` | `[32768:36864]` |
| 3 | User data 1 | Packet `[57728:61824]` | `[36864:40960]` |
| 4 | User data 2 | Packet `[61824:65920]` | `[40960:45056]` |
| 5 | User data 3 | Packet `[65920:70016]` | `[45056:49152]` |
| 6 | New user PD | Complete shadow constructor output | `[49152:53248]` |
| 7 | New user PT | Complete shadow constructor output | `[53248:57344]` |

No address is taken from the old active-memory fields in the prepare context.

## Bundle layout and records

All intervals are half-open.

| Interval | Meaning |
| --- | --- |
| `[0:20480]` | Original unique authoritative joint lease; never written by this component |
| `[20480:20736]` | 256-byte output header; `HKXJB001` READY word at 20480 |
| `[20736:20992]` | Eight 32-byte page records |
| `[20992:24576]` | Zero padding |
| `[24576:57344]` | Eight complete page payloads in lease order |
| `[57344:61440]` | Read-only comparison copy of authoritative BEFORE |
| `[61440:65536]` | Read-only comparison copy of authoritative AFTER |

Each page record contains four u64 fields: page index, lease physical address, packet offset or generated-page tag, and bundle payload offset. The first six records use the packet offsets in the table above. Generated PD uses tag `UINT64_MAX`; generated PT uses `UINT64_MAX-1`. These tags are never dereferenced as packet offsets.

The header binds packet generation, inode/epoch, entry/rsp, lease used size, arena count and free counts. It records eight total pages, six data pages, two shadow pages, phase 1 and zero current statuses. Header and comparison copies are output descriptions, not a second ownership authority.

## Ordered validation and refusal behavior

The component first checks both exact descriptor extents. An incorrect extent returns `-EINVAL` without payload reads or writes. Preexisting READY bytes can remain untouched in this case, which is why consumers must also require this invocation's complete zero return.

With exact extents, the entire output interval `[20480:65536]` is zeroed before either status is inspected. A nonzero prepare status has priority and is forwarded unchanged across all 64 bits. A nonzero reserve status is then forwarded unchanged. Neither case reads packet or lease payload bytes or calls the shadow provider.

A zero/zero invocation then checks phase, joint receipt geometry and the complete retained packet validation. The packet validation reuses the original prepared-packet helper closure and checks its before/after context restrictions, canonical plans, full page copies, syscall frame and NONBLOCK data.

Next, all 4096 bytes of `packet[148416:152512]`, the old context's official PMM region, must equal `bundle[12288:16384]`, the authoritative joint BEFORE snapshot. This includes unused-capacity tail bytes. A packet describing a different PMM starting state is refused even if its internal before/after copies remain mutually consistent.

Only after those checks does the binder pass the same current reserve-status scalar, the same lease read-only view, and `bundle[49152:57344]` to the actual shadow provider. All loans end before output validation and data materialization.

The binder independently checks all 8192 returned table bytes. Seven u64 entries must have these exact values:

| Table | Slot | Required value |
| --- | --- | --- |
| New PD | 0 | Lease PA 7 OR 7 |
| New PT | 0 | Lease PA 1 OR 5 |
| New PT | 2 | Lease PA 0 OR `(1<<63) OR 7` |
| New PT | 4..7 | Lease PA 2..5 OR `(1<<63) OR 7` |

All other entries must be zero, including guard slots 1 and 3 and the old anonymous PD slot 1. The future PDPT slot 1 target is lease PA 6; this component never changes that parent entry.

A nonzero shadow return is forwarded at full width. An incorrect shadow byte is `-EIO`. Both paths clear the complete output again before returning, including any bytes a faulty provider wrote. With admitted extents, all ordinary refusal returns leave zero output and preserve all lease and packet bytes. Phase refusal is `-EBUSY`; invalid geometry is `-EINVAL`; packet or BEFORE mismatch is `-EIO`.

On success, six whole packet pages are copied, eight records and the comparison snapshots are written, and READY is written last. The provider's table output has already been validated. No success or failure path changes the authoritative phase or official PMM state.

These guarantees concern stable resident disjoint buffers under the caller's exclusive interval. They do not claim concurrent, interrupt, DMA, or fault atomicity.

## Derivation and evidence

The author pins the original binder, joint owner, prepare source, memory-claim source and actual shadow provider. It retains thirteen helper functions by exact inverse renaming: the original full packet validator, the joint owner's bytewise equality helper, ten original prepare helpers and the original byte-copy helper. The complete final emitted functions are inversely checked, including the private SSA prefix rename.

The HIA source is 64132 bytes, SHA-256 `0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f`. The shadow source is 18540 bytes, SHA-256 `42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f`.

The unchanged selected disjoint compiler `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` compiled the exact binder twice with an empty PATH. Both actual exits were zero and both complete outputs were identical: 56304-byte ELF objects, SHA-256 `8374ee6145ee842619082484bfabc20b7ad004e1b1ecf18f37e10209a3c375be`. Full stdin/stdout/stderr/argv/exit records are retained. Generated subjects were never executed. Complete ABI/link/stack qualification is separate and does not inherit the old six-frame or 21-object graph's bound.

The complete source/data campaign passed 85 cases: 81 fixed cases and four explicit weakening controls. It retained 1260 actual original-PMM source interpretations and 26 actual shadow-source interpretations, including 20 explicitly injected shadow-boundary faults. A separate one-case smoke also passed with 20 PMM calls and one shadow call. The capsule records complete input/output bytes, ordered writes and original provider calls. The tests interpret the real joint owner and original PMM in place through the same bundle, then the real binder and shadow source. The prepare packet is an explicit synthetic ready fixture with the actual PMM-before bytes inserted into both preserved context regions; no composed prepare or ELF-admission execution is claimed. Negative controls deliberately weaken page selection, BEFORE matching, table validation and READY ordering so the independent oracles must detect each defect.

The initial author checkpoint checked the packet inverse before its final private SSA rename. The final author additionally checks the complete emitted functions after that rename. Source and ABI bytes remain identical; the original and corrected author bytes and the explicit final inverse readback are retained.

## Remaining caller and terminal obligations

This private plan is not a live exec transaction. A new joint caller must supply and preserve the same actual statuses and the unique in-place lease, and use the original joint abort after a binding refusal when reserve succeeded. Abort failure must retain the authority and prevent overwrite.

The old six-frame path caller, binder and live-context gate do not accept this eight-frame layout. A joint current-context gate must compare live official PMM with the authoritative AFTER and bind every other required old-context byte before publication. This binder has no live context root and cannot perform that check.

The future terminal must revalidate through the original joint handoff, assume responsibility for all eight frames, and establish actual physical access, current topology and parent-root provenance. It must materialize the six data pages and both new tables, handle shared supervisor aliases and TLB ordering, and settle every pre-publication refusal after handoff. Old initial data, old anonymous/heap resources, limited FD/pin/NONBLOCK fragments and the syscall return frame require their own exact ownership and publication contract. A whole prepared-after context copy would overwrite newer PMM allocations and is not authorized by this plan.

No default stack budget, runtime entry, privileged allowlist, guest campaign or full Linux qualification changes here.
