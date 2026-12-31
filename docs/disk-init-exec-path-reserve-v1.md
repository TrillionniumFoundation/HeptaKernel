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

At this source checkpoint, composed source/data verification and the new 21-object linked graph and stack proof are being completed separately. Previous 18-object prepare and two-object owner bounds are not inherited. Actual generated-subject executions, guest executions and hardware publications for this increment are zero. Default runtime adoption remains false.
