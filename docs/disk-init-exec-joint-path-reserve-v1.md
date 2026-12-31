# Private pathname prepare and joint eight-frame reservation

This HIA caller connects the completed private pathname preparation to the actual original PMM reservation and the joint eight-frame binder and private shadow-table constructor. Its successful result means that one private transaction, six newly reserved data frames, two newly reserved shadow-table frames and one binding plan remain owned by the caller. The entry is not installed as syscall 59 and performs no physical-frame access or hardware publication.

## Interface and storage

`native_disk_init_exec_joint_path_reserve_v1(raw:readbuf[160], context:mutbuf[122880], workspace:mutbuf[522800]) -> u64` uses six machine argument words. `native_disk_init_exec_joint_path_reserve_abort_v1(context:mutbuf[122880], workspace:mutbuf[522800]) -> u64` uses four.

The original runtime context layout places the official PMM metadata at offset 4096 for 4096 bytes and the original pool at offset 40960 for 12288 bytes. The caller borrows these actual context subregions directly; it does not use packet snapshots as allocator authority. Runtime admission of those roots, residency and exclusion remain obligations of the future installed caller.

The workspace retains the original private packet at `[132096,522800)`. After preparation and all of its loans end, the completed capture prefix is reused as the binder bundle `[0,65536)`. Its first 20480 bytes are the sole authoritative lease, written directly by the original reserve entry. A 64-byte observation record occupies `[65536,65600)`. It has no allocation or lease authority.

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

The single lease owns eight frames under one authoritative before/after PMM transition. Lease indices 0, 1 and 2–5 are stack, code and four data pages; indices 6 and 7 are the new PD and PT. The binder retains six complete data pages followed by the complete new PD/PT bytes. The PD/PT bytes are still private buffer contents, not writes to the reserved physical frames. Materialization aliases, live hardware/process validation, terminal handoff, one defined hardware publication and old/new image lifetime settlement remain separate work.

## Exact derivation and actual compilation

The author retains the complete parent caller by an exact inverse transformation: five public symbol substitutions, the private `ers_` to `ejr_` renaming and twenty layout constants increased by 8192. Reversing those changes reproduces the complete 68610-byte parent source, SHA-256 `38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292`. A separate inverse check reproduces all twenty functions of the original pathname prepare source. No prepare logic, privileged import or original cleanup behavior is replaced.

The generated caller is 68634 bytes, SHA-256 `17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e`. It has 27 functions and seven imports. The original selected user-views compiler, SHA-256 `8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a`, actually compiled these exact bytes twice with an empty PATH. Both calls exited zero with empty stderr and identical complete 54104-byte objects, SHA-256 `9ab7fcfde30b86644779a9ef4871c55a34abd2db52e673e9256032012b75202f`.

The ABI's runtime and compiler qualification flags are not changed by that observation. Complete linked-graph ABI, relocation and stack qualification is a separate evidence scope. The former 18-, 21- and two-object stack bounds are not inherited by the joint graph.

## Composed source/data verification

The final suite passed 50 cases: 48 fixed-source cases and two expected-failure source-weakening controls. The complete caller, joint reserve/abort/handoff, original PMM, joint binder and shadow constructor are interpreted over Python-owned byte buffers. Only the privileged prepare boundary is replaced by an explicitly labelled synthetic current-root packet model. This does not execute privileged pathname capture or the original ELF admission path.

The final run crossed 256 PMM boundaries: 247 were actual interpretations of the unchanged original PMM source, and nine were explicitly modelled refusals. Those nine are the eight allocation refusal positions and one abort-query refusal. Seven shadow-provider calls interpreted the actual constructor. A separate smoke run passed one case with ten original PMM interpretations and one actual shadow interpretation.

Coverage includes invalid root extents before any payload access, occupied authority, current full-width prepare statuses, insufficient current free pages, partial allocation refusal at each of the eight allocation calls, eight-arena frame selection, complete data and table binding, malformed packet rejection, shadow-byte corruption and high-32-bit provider status rejection. Binding refusals exercise actual original abort. Tests also cover successful explicit abort and reuse, handoff followed by refused reserve and abort, stale official metadata, retained authority after a failed rollback, and a later successful explicit abort following a temporary provider refusal.

Every case retains all three complete input/output roots and ordered writes. The raw root remains read-only. Official metadata is the only mutable context subregion; the rest of the live context remains unchanged. Nested loan checks bind the actual pool, metadata, packet, lease and tables to the same root allocations, and verify that loans end before their reuse.

The two weakening controls remove the occupied-receipt guard or skip the original abort. The suite records the actual detected failures, respectively `current return mismatch` and `missing original abort`, as expected negative controls. Their modified source and complete byte traces are retained.

## Original failed test and correction

The first full run stopped at `reserve-partial-refusal-2` after 27 passing cases. The injected original-provider boundary returned u32 status 5. The unchanged joint owner's `allocator_error` path maps exactly that code to `-ENOMEM`, so the actual full-width caller result was `-12`. The initial test incorrectly expected `-EIO`.

Only two test expectation lines changed: the partial-refusal expected return and its observation-record reserve status. No HIA, ABI, provider mapping, fixture, interpreter or control flow changed. The original 29058-byte test, SHA-256 `db20d26acb5dbda139c7d9a966a9be782db85f54d3ca5d0072c860a93ca4b1f5`, all 28 attempted case traces and the original nonzero process exit remain preserved. The final test is 29060 bytes, SHA-256 `23ca42a09b3f1b23aaf8f765adc077ed659850c46eaf50a11cdbd7776597c8d5`.

## Reproduction and retained evidence

Run the author to reproduce the source and ABI:

```sh
python3 -I -S -B tools/author_disk_init_exec_joint_path_reserve_v1.py --check
python3 -I -S -B tests/test_disk_init_exec_joint_path_reserve_source_v1.py --output /absolute/fresh/output
```

The current Git checkpoint retains the five completed supervisor process observations, their complete stdout/stderr bytes, launch arguments, the original failed test, and the setup/compile scripts in [the stream checkpoint](../validation/exec-joint-path-reserve-v1-20261231/stream-checkpoint/README.md). The full case roots, ordered writes, provider traces, selected-compiler bytes and complete compile artifacts remain on AI395 under `/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-reserve-v1`. The AI395 tool interface became unavailable during packaging preparation. The complete archive, member readback and strict archive restoration are pending; this checkpoint does not claim they are complete. Saved compiler objects have not been executed.

This increment makes no physical-frame access or hardware publication and executes no generated subject or guest. The joint private success remains an owned preparation result. Default runtime adoption remains false.
