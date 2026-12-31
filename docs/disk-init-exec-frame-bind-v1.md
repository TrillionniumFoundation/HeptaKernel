# Private exec packet to six-frame binding, version 1

This component binds all six prepared page images to the physical addresses in one current, authoritative six-frame lease. It writes a private, inspectable plan and leaves the lease in `PRIVATE_READY`. It performs no physical memory write, page-table change, CR3 change, syscall return, or lease handoff.

The source is `src/disk_init_exec_frame_bind_v1.hepta`; its reproducible author and complete ABI are `tools/author_disk_init_exec_frame_bind_v1.py` and `compatibility/disk-init-exec-frame-bind-v1-abi.json`. This is a new ordinary `hepta.hia.program.disjoint.v1` component with no imports or privileged operations. It does not change the original prepare packet, reserve owner, PMM provider, privileged allowlist, or default syscall 59 routing.

## Ordinary ABI and current-call obligations

```text
native_disk_init_exec_frame_bind_v1(
    prepare_status: u64,
    reserve_status: u64,
    packet: readbuf[390704],
    bundle: mutbuf[57344]
) -> u64
```

The two scalars and two buffer descriptors occupy six machine argument words. The public entry consumes both full-width status scalars before calling any helper that receives packet and bundle views. No helper requires an eight-word ordinary call.

The caller must pass the complete returns from the actual current prepare and reserve invocations. A saved status field, a truncated low 32 bits, or a READY word is not a substitute. The packet must be the same private allocation produced by that prepare call and must remain unchanged until all consumers finish.

The original reserve call must write directly through a mutable view of `bundle[0:20480]`. That prefix is the sole authoritative lease allocation. The pool, actual official PMM metadata, and the same exclusive, nonreentrant ownership interval remain reserve-caller obligations. A copy of a phase-1 receipt does not become another lease, and changing the authoritative receipt to phase 2 does not globally revoke arbitrary copies. Consumers must never use copied lease snapshots as independent authorities.

The packet and bundle must be resident, stable, disjoint roots. The binder preserves every byte of the complete packet and of `bundle[0:20480]` on every success and refusal path.

## Bundle layout

All intervals below use a start offset and byte count.

| Region | Offset | Bytes | Meaning |
| --- | ---: | ---: | --- |
| Original authoritative lease | 0 | 20480 | Receipt and scratch plus original PMM before/after snapshots; binder never writes it |
| Binding header | 20480 | 256 | READY, fixed geometry, statuses, lease fields, and exec identity |
| Six page records | 20736 | 192 | Six records of 32 bytes |
| Reserved gap | 20928 | 3648 | Zero after every accepted-extent call |
| Six complete page images | 24576 | 24576 | Stack, code, and four data pages |
| Bound PMM before snapshot | 49152 | 4096 | Read-only comparison datum copied from lease offset 12288 |
| Bound PMM after snapshot | 53248 | 4096 | Read-only comparison datum copied from lease offset 16384 |

The writable interval is exactly `[20480,57344)`. The final successful write publishes the little-endian eight-byte READY marker `HKXFB001` at offset 20480. Header offsets 72 and 80 record zero statuses only after the public entry has consumed the two actual zero returns.

Each page record contains four unsigned 64-bit words: page index, physical address from the original lease, source offset in the prepared packet, and destination offset within this bundle.

| Index | Page | Packet source | Bundle destination | Lease address word |
| ---: | --- | ---: | ---: | ---: |
| 0 | Stack | 74784 | 24576 | 128 |
| 1 | Code | 49536 | 28672 | 136 |
| 2 | Data 0 | 53632 | 32768 | 144 |
| 3 | Data 1 | 57728 | 36864 | 152 |
| 4 | Data 2 | 61824 | 40960 | 160 |
| 5 | Data 3 | 65920 | 45056 | 168 |

Every row copies all 4096 bytes. The physical addresses come exclusively from the current reserve receipt. Old active-memory page fields in the prepare context are never rewritten or used as the new lease's addresses.

The before/after PMM copies at offsets 49152 and 53248 are comparison data. They are neither another lease nor a verification of the current official metadata. The binder has no official-metadata descriptor and cannot independently perform the original PMM replay.

## Validation and refusal ordering

The public entry first checks both exact descriptor extents. Invalid extents return unsigned `-EINVAL` with zero payload reads and zero writes. A stale READY word may therefore remain in an invalidly shaped output; consumption always requires a current return of zero as well as the complete contract.

For accepted extents, the binder clears the entire output interval before it checks either status or any lease/packet payload. A nonzero prepare status is forwarded unchanged; otherwise a nonzero reserve status is forwarded unchanged. This includes nonzero high 32 bits and preserves prepare-error priority.

Both statuses must be zero before phase validation. A lease phase other than `PRIVATE_READY = 1` returns unsigned `-EBUSY`. The lease checks cover fixed receipt fields, reserved words, free-count transition, six distinct page-aligned addresses in the admitted physical window, and arena indices. A malformed receipt returns unsigned `-EINVAL`.

The packet checks cover the outer READY, exact geometry, zero provider statuses, stage 7, reserved fields, the nested plan READY and stage 3, identity coupling, and the old/next exec epoch relation. The original read-only prepare binding checks are retained by exact helper-body inverse transformation. A malformed packet returns unsigned `-EIO`.

No refusal publishes a new binding READY. Refusals preserve the complete original lease even when that lease is malformed. Only the validly sized output suffix is invalidated. The function returns zero only after writing every record, full page, comparison snapshot, and header field, then READY last.

## Cleanup and terminal boundary

Binding success does not consume or hand off the lease. The caller still owns its six private data frames and all obligations of `PRIVATE_READY`. A caller whose actual reserve succeeded must use the original abort contract if binding or later preparation fails. If original abort refuses, the caller must retain the authoritative lease and official metadata for recovery; it must not clear or overwrite that owner to retry.

The future terminal must compare this plan with the same authoritative lease, perform the original handoff validation against the actual admitted pool and current official metadata, and assume all frame lifetime and cleanup responsibility after handoff. Reserve-layer abort is forbidden after phase 2. The binding's copied phase-1 fields are observations made before handoff; they are not an independent state machine.

Six data frames and shadow page-table frames require separate owners. This component allocates no shadow tables and does not prove page-table publication, interrupt safety, SMP exclusion, TLB invalidation, old-image reclamation, or initial six-frame release.

The prepare packet retains an old live-context snapshot. After reserve has changed official PMM state, copying that whole old context back would discard the new allocation. A future terminal must retain the new actual PMM state and publish only the permitted FD/OFD, pin, and NONBLOCK fragments under their original contracts. This binder performs no such context publication.

## Source and compiler evidence

The fixed HIA source SHA-256 is `2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549` (54685 bytes). Eleven retained helper bodies reverse exactly to the pinned original prepare and memory-claim sources. The source CFG check reaches all 15 functions.

The already selected disjoint compiler, SHA-256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`, actually compiled this exact source twice through stdin with an empty PATH. Both invocations returned zero with empty stderr and identical 47992-byte x86-64 ET_REL output, SHA-256 `7e6741cd2d187e2b5309375ac88465dbcec77217349bddac4be30c90f581b896`. The generated objects were not executed.

`tests/test_disk_init_exec_frame_bind_source_v1.py` interprets the actual source over byte buffers. Its ready packet is an explicit synthetic unit fixture; it does not establish a real ELF admission or a composed prepare invocation. Each lease is created directly in the same bundle allocation by interpreting the actual final reserve owner and original PMM provider.

The complete run passed 23 cases: 21 cases against the fixed source and two deliberate source-weakening controls. Coverage includes full-width status refusals, prepare-error priority, four exact-extent refusals with preexisting READY, terminal-owned refusal, five receipt corruptions, five packet corruptions followed by original abort, and a successful bind followed by original handoff and refused abort. The controls distinguish a wrong stack-page source and READY written before the payload even though their current function return remains zero.

The complete run records 280 original PMM provider calls. The separate positive smoke case records another 16. The binder itself makes no provider call. Complete case inputs, output roots, ordered write traces, source controls, compile stdin source, binary stdout, stderr, argv, timeout, and process exit records are retained under `validation/exec-frame-bind-source-v1-20261231/`.

Restore the complete capsule without executing any subject:

```sh
python3 -I -S -B tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py \
  --archive validation/exec-frame-bind-source-v1-20261231/evidence.tar.xz \
  --manifest validation/exec-frame-bind-source-v1-20261231/manifest.json \
  --output /tmp/heptakernel-exec-frame-bind-source-v1
```

The existing strict evidence restorer is reused with explicit paths. Its historical reserve-schema name does not change the binder scope recorded in the manifest and summary. It validates every member's bytes, hash, and mode and requires a fresh destination.

Standalone binder linking and stack analysis are separate evidence. Neither the previous 18-object prepare graph nor the reserve owner's two-object stack result qualifies a graph containing this binder. The actual prepare/reserve/bind caller, its complete stack, live syscall 59, and hardware publication remain unqualified by this source/data capsule. Runtime qualification and default runtime adoption remain false.
