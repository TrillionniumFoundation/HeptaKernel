# Private pathname prepare, reserve and bind caller

This HIA caller connects the completed private pathname preparation to the actual original PMM reservation and the six-page binder. Its successful result means that one private transaction, six newly reserved data frames and one binding plan remain owned by the caller. The entry is not installed as syscall 59 and performs no physical-frame access or hardware publication.

## Interface and storage

`native_disk_init_exec_path_reserve_v1(raw:readbuf[160], context:mutbuf[122880], workspace:mutbuf[522800]) -> u64` uses six machine argument words. `native_disk_init_exec_path_reserve_abort_v1(context:mutbuf[122880], workspace:mutbuf[522800]) -> u64` uses four.

The original runtime context layout places the official PMM metadata at offset 4096 for 4096 bytes and the original pool at offset 40960 for 12288 bytes. The caller borrows these actual context subregions directly; it does not use packet snapshots as allocator authority. Runtime admission of those roots, residency and exclusion remain obligations of the future installed caller.

The workspace retains the original private packet at `[132096,522800)`. After preparation and all of its loans end, the completed capture prefix is reused as the binder bundle `[0,57344)`. Its first 20480 bytes are the sole authoritative lease, written directly by the original reserve entry. A 64-byte observation record occupies `[57344,57408)`. It has no allocation or lease authority.

## Current-call and cleanup ordering

All root extents are checked before any payload access. Before preparation or any write, the caller requires every byte of the 256-byte authoritative receipt to be zero. A nonempty receipt returns full-width `-EBUSY` and is not overwritten, including after an earlier unsuccessful rollback or terminal handoff.

The complete original 20-function pathname preparation source is retained by exact inverse private renaming. It receives a read-only loan of the live context. Only after the preparation returns and its loans end does the new wrapper revoke the old capture READY words and reuse the prefix.

Reserve receives the original pool, actual official metadata and the direct lease subview. After all reserve loans end, the binder receives the exact current full-width prepare and reserve returns, the same packet and the same bundle allocation. No saved status or READY marker substitutes for a producer return.

A reserve refusal does not invoke abort because no reservation was published. A binding refusal after a successful reserve invokes the original abort exactly once. If abort succeeds, the binding error is returned. If abort refuses, its error is returned and the authoritative lease is retained. A later new transaction then refuses the occupied receipt. Every admitted failed transaction clears packet and binding READY; invalid extents and the occupied-receipt gate perform no writes.

The explicit abort entry borrows the same pool, official metadata and authoritative lease. Successful abort revokes packet and binding READY and records the current abort result. A refused explicit abort leaves those observations intact, while the original owner may change private replay scratch on a late refusal. Consumers must check the current complete return even if older READY words remain present.

Unexpected positive nonzero producer results are normalized to `-EIO`; their original full-width values remain in the current observation record. No status is narrowed.

## Observation record

The little-endian READY marker is `HKXTC001`. The eight words contain magic, version, current called-mask, prepare status, reserve status, binding status, abort status and returned status. Called bits are 1, 2, 4 and 8. Uncalled status words are all ones and are interpreted only with that mask. The complete result is recorded before this observation READY is written last.

The record cannot authorize another lease, prove concurrency exclusion or replace the current return. Invalid-shape and occupied-receipt refusals leave the old record unchanged. A failed explicit abort also leaves it unchanged.

## Ownership and terminal boundary

Raw input, live context and dedicated workspace must be resident, stable and disjoint. The workspace starts zeroed or is reused only after successful lease revocation. Exactly one authoritative lease allocation remains under exclusive nonreentrant BSP ownership through reservation, abort or future terminal settlement. Byte copies are observations, not additional consumable leases.

The packet was created before reservation. Its before and after context snapshots therefore contain the old PMM bitmap. A future terminal must validate live context against that before snapshot with the lease's after metadata substituted. It must publish only the separately admitted FD/OFD, pin and NONBLOCK fragments; copying the complete old packet after-context over live context would discard the new allocation.

Shadow-table resources, materialization aliases, live hardware/process validation, terminal handoff, one defined hardware publication and old/new image lifetime settlement remain separate work. Six reserved data pages do not supply a shadow-table owner.

## Current verification checkpoint

The reproducible author emits 68610 bytes, SHA-256 `38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292`: 27 functions, seven imports, complete original prepare inverse and no unreachable source blocks. There are no new privileged imports.

The original restored user-views compiler actually compiled this exact source twice. Both calls returned zero with empty stderr and identical 54088-byte objects, SHA-256 `4ef9ab95a482a0a8c8c3143b68d7eff0bebd82dccca26bc88c5c3d93277421f6`. The original read-only object inspector accepted all nine ABI records and eight external rel32 sites, including both abort call sites.

The complete composed source/data run passed 37 cases: 35 fixed-source cases and two source-weakening controls, with 122 interpreted calls to the original PMM implementation. A separate one-case smoke run made eight original PMM calls. The harness interprets the actual caller, reserve/abort/handoff, PMM and binder source over Python-owned byte buffers. It replaces only the privileged pathname-prepare boundary with an explicitly labelled current-root packet model; it does not claim privileged capture or ELF admission execution.

The fixed cases cover exact root extents before payload access, occupied receipts, current full-width prepare failures, insufficient current free pages, binding rejection with exact official-metadata rollback, explicit abort and reuse, original terminal handoff, stale allocator rejection and retained authority after a failed rollback. Every case retains all before/after roots and globally ordered writes. The two weakening controls remove the occupied-receipt guard or the original abort call. Their actual failure reasons are preserved and checked as `current return mismatch` and `missing original abort`.

`tools/check_disk_init_exec_path_reserve_resources_v1.py` independently reads the original runtime105 report, both ELF images and complete symbol outputs. It checks all 643 symbols in each image, the original explicit ELF32 `SHN_ABS HIGH_ALIAS` conversion, every byte of the loaded 122880-byte context, the direct official/pool subviews and the disjoint workspace intervals. The original context is at `0x401000`, official PMM metadata at `0x402000` and pool at `0x40b000`. The initial checker incorrectly required the 64-bit absolute constant in ELF32; its actual failure and exact source are retained, together with the five-hunk correction. No symbol or original gate was removed. Initial zero bytes are not live allocator provenance.

Complete evidence is in [the caller capsule](../validation/exec-path-reserve-source-v1-20261231/README.md). The archive has 776 regular members and 135793322 payload bytes, retains both actual compiler calls and the full selected compiler binary, all 146 actually imported reader inputs within a pinned 405-file helper closure, complete process records, failed attempts, source controls and resource inputs. Its 2389120 compressed bytes have SHA-256 `abce8ff40e7ae5936023f96edde40723220c20a9995df3c164af136e54d874d5`. Complete XZ/tar termination and all restored bytes and modes passed.

The new 21-object linked graph and its independent stack analysis are separate evidence. Previous 18-object prepare and two-object owner bounds are not inherited. Generated-subject executions, guest executions and hardware publications for this source/data/resource increment are zero. Default runtime adoption remains false.
