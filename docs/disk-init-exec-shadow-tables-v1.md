# Joint exec private shadow table constructor

The HIA module constructs complete private user PD and PT pages from the current eight-frame joint reservation. It produces the exact page bytes needed by the joint binder. The sole ownership authority remains the joint lease.

## Interface and ordering

`native_disk_init_exec_shadow_tables_v1(current_status:u64, lease:readbuf[20480], tables:mutbuf[8192]) -> u64` has five machine argument words, no imports, and effects read,write,trap.

Both descriptor lengths are checked before any payload read or write. An invalid extent returns -EINVAL and preserves the complete output. For valid extents, the entire 8192-byte output is cleared before examining the status. Complete negative current returns are forwarded unchanged; unexpected positive values return -EPROTO. Neither path reads lease payload. A non-private phase returns -EBUSY. Invalid joint receipt geometry returns -EINVAL.

Successful construction requires the joint HKXJS001/version 1/count 8/purpose 4 receipt with phase 1, valid metadata and arena ranges, a count decrease of eight, eight aligned in-range pairwise distinct frames, and all eight arena indices in range. Physical pages begin at receipt offset 128; the eight arena indices begin at 192. Old six-frame receipts are incompatible.

The input lease remains byte-identical on every path. The output contains no new READY word or independent ownership token.

## Complete two-page result

The first 4096 bytes are the new user PD, whose physical frame is lease page 6. The second page is the new user PT, whose physical frame is lease page 7.

| Table / entry | Frame | Flags |
| --- | --- | --- |
| PD[0] | lease[7], new user PT | 0x007 |
| PT[0] | lease[1], code | 0x005 |
| PT[2] | lease[0], stack | 0x8000000000000007 |
| PT[4..7] | lease[2..5], data | 0x8000000000000007 |

All other entries are zero. PT[1] and PT[3] remain guards. PD[1] carries no previous anonymous mapping. The candidate parent is the current PDPT[1], with eventual value lease[6] | 7; this function never changes that parent.

The future parent covers [0x40000000,0x80000000) and the shared supervisor alias [0xffff800040000000,0xffff800080000000). Publication must account for both aliases.

## Actual source and data verification

The reproducible author emits 18540 HIA bytes, SHA-256 42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f. There are four functions and no imports. The two scalar byte helpers are exact inverse renamings of the existing binder helpers.

Two actual calls to the original selected disjoint compiler returned zero with empty stderr and identical 14800-byte objects, SHA-256 df296ec874a121120fbc5bc3942d4b3899b5bbcc408f61101663ba449a1f34a3. Commands, full source stdin, environment, complete streams, exits and compiler bytes are retained.

The source/data suite passed 104 cases: 99 fixed-source cases and five expected-failure source controls. The fixture first interprets the actual joint owner and original PMM, producing one current lease through ten PMM calls across two arenas. An independent set-based oracle checks the complete official metadata transition and all selected physical pages and arena indices. The positive constructor then consumes that same allocation and current return.

Coverage includes all 1024 output entries, the 28 frame pairs, per-frame alignment/range/arena checks, full-width return semantics, both descriptor extents, phase/header/count geometry and retirement of previous successful output. The constructor makes zero PMM calls, changes no lease bytes and leaves no outstanding loans.

The five controls detect omitted full-output retirement, ignored current status, a PD pointing to itself, an executable stack and skipped shadow-frame distinctness. Complete before/after roots, ordered writes, control source and exact verification errors are retained. A separate one-case smoke also passed. Source interpretation executes no native subject or guest.

## Remaining integration obligations

The scalar must be the actual current joint reserve result. Resident, stable, disjoint roots and continuous exclusive ownership remain caller obligations. A byte-valid receipt does not authenticate physical provenance or create another lease.

The future caller must replay the original allocator and perform the joint handoff against current official metadata. The terminal must validate physical roots and live topology, materialize the pages, reconcile previous frames and process context, preserve CPU/DMA exclusion and implement the required TLB sequence. The joint binder consumes these private bytes under a separately qualified contract.

Default runtime adoption, live page-table publication and full Linux acceptance remain HOLD. The module does not inherit another graph's static stack bounds.

## Complete evidence capsule

The complete source/data and compiler evidence is in validation/exec-shadow-tables-source-v1-20261231. Its 214104-byte archive (SHA-256 cfc4fd545c021b2c8ae70fa9e40522011e5be1b46f763cf9e57ed6d16442ef07) contains 626 regular files and 13666071 payload bytes. Complete XZ/tar ending checks and actual restoration through the unchanged original restorer verified every member byte and mode. The capsule retains all four authoritative host outcomes and complete logs, the full compiler, all source inputs, full roots and source controls. The separate one-case smoke is not added to the current 104-case count.
