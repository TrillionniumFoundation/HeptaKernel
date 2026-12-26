# Aggregate lifecycle owner plan v1

Status: **unexecuted candidate**. This adds a numerical authority check and a pure next-generation planner. It does not connect to TLS v2, PIT v3, the default runtime, an old selected-return entry, or any physical resource operation.

## The missing relation this version makes explicit

The old 1408-byte TLS authority admits only registry epochs 1, 2 and 3. The standalone consumed-slot rearm advances a consumed ledger to a later epoch, while the old selected-return consumer still rejects that epoch. TLS embeds its ledger at byte640; the separate rusage object embeds a ledger at byte0. They cannot be overlaid or safely rebound by changing one field. The prior audit is preserved at c3d47f10a3ebd7a119368ab91d1257775bc2bd21.

This candidate therefore uses a separate **1960-byte logical image**, with a new magic/version. A check accepts canonical LIVE, WAITABLE and CONSUMED histories at general nonzero u64 epochs, subject to the original event-order rules. No existing source, frozen lock or VM changes.

The original five used rearm/terminal helper bodies remain exact. A three-edit complete inverse recovers the original b710ef155b78fb49896c8d5e44ca79bf86ff9516 source, including the replaced public entry and the unused mutable-reader wrapper.

## Entrypoints

| Entry | Parameters | Physical words | Effect |
|---|---|---:|---|
| native_task_aggregate_owner_check_v1 | readonly1960 | 2 | Check logical consistency |
| native_task_aggregate_rearm_plan_v1 | readonly1960, readonly304, mutable1960 | 6 | Write an uninstalled next-generation image |

The mutable output must be disjoint from both readonly inputs. The two readonly inputs may share underlying storage under the existing disjoint profile. Callers must hold the real serialized owner; borrowed buffers do not establish thread safety, protected origin or physical ownership.

All words retain full u64 values. PID admission remains 1..2147483647; there is no low32 normalization. Returned errors use the original u64 encodings.

## Complete layout

| Bytes | Meaning |
|---|---|
| 0..63 | New magic/version, nonzero logical revision, selected slot, run mask, wait fields, action |
| 64..191 | Original numerical base config |
| 192..319 | Parent/child task records |
| 320..479 | Complete parent continuation |
| 480..639 | Complete child continuation |
| 640..767 | One canonical terminal ledger |
| 768..855 | Parent accumulated child usage |
| 856..887 | Child-event identity binding |
| 888..975 | Child terminal usage |
| 976..1039 /1040..1359 | Parent TLS identity binding / logical owner image |
| 1360..1423 /1424..1743 | Child TLS identity binding / logical owner image |
| 1744..1871 | Original numerical resource-binding fields |
| 1872..1959 | Parent total before this child's event |

The numeric resource checks retain the original nine intervals and alignment/disjointness rules. The new authority interval is1960 bytes. Both context intervals remain the actual original122880 bytes. These are arithmetic checks over addresses, not proofs of mappings, permissions, physical allocation or reclamation.

The last88 bytes are deliberately new. A consumed image must satisfy the original rusage merge equation between its old parent total, child terminal total and current parent total. The protected owner must retain that earlier total. It cannot generally be reconstructed from the old336-byte post-merge image: a maxrss merge loses information.

## Generation and accounting invariants

Config, task records, terminal ledger and TLS binding/owner identities must agree. The original generic ledger check enforces nonzero epochs, event<=registry, and consumed>event with consumed<=registry. The fixed TLS1/2/3 epoch pattern is not inherited.

LIVE has no child-event binding or child total; both are all zero. WAITABLE has a complete matching event identity and an unchanged parent total. CONSUMED retains that binding and requires current parent usage to equal the original merge: all non-max metrics add modulo2^64 and maxrss takes the maximum. A rearm does not add the child again.

The planner matches registry epoch, complete parent/child handles, aggregate revision, both ownership epochs and both TLS generations. It requires a consumed child and a settled selected/running parent with no pending wait. Other historical phases can be checked but are not rearm-ready.

It advances registry epoch, aggregate revision, child incarnation and child ownership epoch by one without wrap. Registry admission leaves room for one later terminal publication and consumption. UINT64_MAX is a terminal value for an independently advanced counter; there is no reset-to-one fallback.

The child's local TLS generation becomes zero only under a distinct new incarnation and distinct new ownership epoch. Its phase0 image is an uninstalled initialization plan. It is not an APPLIED receipt. Old complete identity tuples cannot authorize the new generation.

## Complete output and invalidation

The current aggregate and request remain readonly. The output is wholly defined on success. It preserves the parent record, parent frame, parent TLS image, parent total and numeric resource bindings. It copies the entire requested160-byte child frame and binds its RIP to the new entry. It updates every child identity duplicate and numeric CR3.

All120 bytes of the old child event binding/usage and all384 bytes of the old child TLS binding/owner are cleared before new child fields are written. Old child owner receipts and pending state do not survive. The preserved parent total becomes the next generation's pre-event parent baseline.

All rejecting checks precede the first write. The output magic is invalidated before copying and written last. Success performs exactly3096 byte stores, including every byte of the three existing bulk copies and two fills. A trap may leave a partial private output; it must be discarded. The marker is not an atomic publication protocol, a concurrency primitive or a physical release witness.

The function is a pure planner. Repeating it against the same unchanged readonly old image produces the same plan. Applying a plan requires the real owner to check the complete old tuple under its lock; this candidate does not perform that apply step.

## Existing language and bounded work

This uses existing HIA operations, including checked disjoint buffer.copy_range, full-range buffer.fill_range, readonly range borrowing, scalar select and ordinary integer/boolean operations. The complete pinned compiler-generator source contains the real bounds guards and CLD/REP MOVSB/STOSB lowering for the bulk operations. No opcode or compiler change is introduced.

The actual source has24 functions,189 blocks,2737 instruction/terminal lines, at most61 lines per block,6 physical parameter words and4 active call frames. The planner directly performs preflight calls; it does not wrap the old four-frame public rearm in a fifth frame.

| Entry | Conservative IR bound | Conservative block bound | Byte-load bound | Byte-store bound |
|---|---:|---:|---:|---:|
| Authority check | 22948 | 884 | 2912 | 0 |
| Rearm planner | 37631 | 2817 | 5952 | 3096 |

The original execution budgets remain65536 instructions and8192 blocks. The metric maxima are independent conservative bounds, not a claim that one input attains all columns. The old terminal helper's unreachable empty-ledger arm is included conservatively.

The frozen R2 VM is unchanged and does **not** accept this candidate without a separately reviewed consumer adaptation. Its local text inventory/caps and opcode subset differ. The new static reader's131072-byte/4096-line shape cap is specific to this candidate and is below the pinned compiler's existing1MiB source admission. This is separate from the unchanged execution fuel and16-word language limit. No SOURCE request or execution is included.

## Independent finite data checks

The full finite plan contains260 inputs:55 admitted plans,11 valid non-consumed histories,4 exhaustion refusals and190 other refusals. It includes wide values above2^53, UINT64_MAX boundaries, PID reuse with a distinct incarnation, owner-identity conflicts, full frame words, numeric resource overlap, stale event/accounting data and exact root lengths.

An independently structured mathematical oracle is compared with the generator's declarative predicates and complete output writes. All55 admitted outputs validate as the next logical generation, retain complete parent spans, clear old child events and reject an old complete request. All refused outputs equal their entire initial byte image. The check also establishes all2048 byte-position/value basis facts for the private little-endian reader.

The finite result has1671 recorded checks. It does not execute the HIA, a Python parser, VM, compiler, native code or any prior harness.

## Integration that remains outside this candidate

A real owner must establish quiescence of selected execution, queues, callbacks, borrowed references, interrupt/NMI paths, old address spaces and TLS/frame resources. It must perform actual teardown/allocation and retain old accounting history. A boolean or ordinary receipt cannot substitute for these events.

The later owner must also invalidate external old wait plans, transfer3584 state, owner1280 work and selected-return artifacts under their actual owners. This code does not clear those separate objects. It does not authenticate the origin of supplied snapshots.

The new1960-byte image and magic are deliberately incompatible with the old TLS v2/PIT v3 selected-return interfaces. The old immutable source and all historical outcomes remain preserved. A new real owner/consumer integration, with its physical prerequisites, requires a separate review.
