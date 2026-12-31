# Joint exec current-context and complete binding admission

The two ordinary HIA modules admit a current eight-frame private exec plan under the same exclusive lease interval.

| Export | Parameters | Machine words | Effect |
| --- | --- | ---: | --- |
| native_disk_init_exec_joint_live_context_v1 | u64 current status, readbuf context[122880], readbuf workspace[522800] | 5 | read, trap |
| native_disk_init_exec_joint_bound_context_v1 | Same status and exact roots | 5 | read, trap |

## Canonical current-context specialization

The joint live-context provider derives from the existing canonical live-context source with sixteen explicit layout constant changes and private/export renaming. The complete inverse exactly equals the original fixed source. The status-handling flow, full current-context comparison and packet-preservation helper are exact inverse copies. Snapshot equality keeps the same three complete comparisons with the explicitly relocated bound-snapshot offsets.

The changed constants bind the joint lease HKXJS001/count 8/purpose 4; joint binder HKXJB001/count 8/bundle 65536; bound-before at 57344; bound-after at 61440; and the unchanged HKXTC001 observation record moved to 65536..65600. The record still requires mask 7, successful current prepare/reserve/bind results, the uncalled-abort sentinel and final zero result.

Exact descriptor refusal returns -EINVAL without payload reads. A complete current negative result is forwarded unchanged before payload reads. An unexpected positive value is -EPROTO. A non-private phase is -EBUSY; inconsistent header, snapshots or preserved packet bytes are -EIO; a changed live context is -EAGAIN.

The full 122880-byte live context must equal the original prepared-before context except that its PMM interval [4096,8192) must equal the unique lease's full AFTER metadata [16384,20480). Replacing that interval with old PMM bytes would discard the eight new allocations.

## Complete joint bound-context gate

The complete gate calls the joint live-context provider exactly once with the same scalar and roots. Any nonzero result is returned unchanged. After zero, eleven exact inverse read-only helpers from the joint binder check lease geometry, the full prepared packet and the complete table layout.

The additional checks cover every word of the 256-byte binding header, all eight records, full six data-page byte copies, all 8192 shadow table bytes, complete padding, the two full PMM comparison snapshots, packet-before PMM equality, the exact current observation record and both retired capture READY words.

Generated PD/PT record tags are UINT64_MAX and UINT64_MAX-1; they are checked as tags and never dereferenced as packet offsets. Data/shadow count fields must be 6 and 2. All unused PD/PT entries and both guard slots must remain zero. Remaining invalid lease geometry is -EINVAL; remaining packet, binding or observation inconsistency is -EIO.

Both modules have no mutable descriptors and perform zero writes. All helper loans end before returning.

## Fixed source and actual compilation checkpoint

| Module | HIA bytes | HIA SHA-256 | Object bytes | Object SHA-256 |
| --- | ---: | --- | ---: | --- |
| Joint live context | 15383 | ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3 | 15696 | 991020884dac8f68581002ee35e5b726bf0b3c9cd98839b73f92e27b72f1ee23 |
| Complete joint bound context | 66878 | a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f | 55000 | 60b7658f9e34330c3cdf20003ff82d77246ccbce87a2a980bda3b927a0a98372 |

Each reproducible author was run and then checked against its complete emitted source and ABI. Both HIA modules were compiled twice with the original selected disjoint compiler, empty PATH and original 60-second timeout. All four actual calls returned zero with empty stderr; both object pairs were byte-identical. Full source stdin, command, environment, cwd, streams, exit codes and compiler bytes are retained.

The joint live source contains seven functions and no imports. The complete joint bound source contains fourteen functions, eleven retained read-only helpers and one ordinary import. Source blocks are reachable and every non-import call resolves inside its own module.

The same-allocation source/data smoke also completed: 16277891 interpreted HIA instructions, one canonical-provider call, all 122880 live-context bytes read, zero writes, zero gate PMM calls and all loans ended. Its producer used the actual joint caller, owner, original PMM, binder and shadow constructor source, with only the privileged preparation boundary modelled.

The complete 109-case suite was launched once. Its last successful host observation reported running; the final outcome is unobserved after the host query interface timed out. The [source/data checkpoint](../validation/exec-joint-context-checkpoint-20261231/README.md) preserves the actual complete host logs, summaries and exact earlier producer fixture. Full roots, object streams and archive restoration are separate pending evidence. Independent joint graph linkage and stack results follow separately; older six-frame two-object and 21-object results do not qualify these graphs.

## Caller and terminal contract

The scalar must be the complete current return of native_disk_init_exec_joint_path_reserve_v1. The roots must be the same live allocations used by that invocation, with exactly one authoritative PRIVATE_READY lease. Resident, stable, disjoint views and continuous nonreentrant exclusion of other CPU/DMA writers remain caller obligations.

The original joint allocator replay and handoff remain necessary. The future terminal must own all post-handoff failures, materialize physical pages, validate live topology and high aliases, sequence TLB changes, reconcile old resources and publish the permitted context and syscall-frame fields. Byte-valid copies provide no extra ownership authority.

New-module runtime adoption, hardware publication and full Linux acceptance remain HOLD. The compilation checkpoint executes no generated subject or guest.
