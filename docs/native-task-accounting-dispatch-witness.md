# Ordinary dispatch witness to receipt observe adapter

The normative contract is [native-task-accounting-dispatch-witness-contract-v1.md](native-task-accounting-dispatch-witness-contract-v1.md): revision 1, 14,557 bytes, SHA256 661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045, Git blob 1024f39749b103f9f934ee0260d78068707c3934. The production copy is byte-for-byte identical to the frozen design contract.

This component validates supplied numeric terminal-dispatch observations and projects accepted facts into the unchanged receipt294 observe entry. Canonical data does not establish a trusted issuer or prove that a dispatcher, EOI, IRET, clock sample, or live scheduler operation occurred.

## Interface

Export: native_task_accounting_dispatch_witness_observe.

| Root | HIA type | Exact bytes |
| --- | --- | ---: |
| Capsule | readbuf | 256 |
| Public receipt | mutbuf | 800 |
| Private work | mutbuf | 2328 |

All three roots are ordinary, fully backed, mutually disjoint, stable allocations with exclusive mutable ownership. The signature occupies six register words. Invalid-address, alias, permission, fault, or short-backed-buffer experiments are outside this scope.

The sole imported symbol is native_task_accounting_dispatch_receipt_observe(readbuf, mutbuf, mutbuf)->u64, with lengths 112/800/2216. Frozen provider HIA: 80,149 bytes, SHA256 292787d384f30d62dcb428cb1bcb03c3ff130d8da3cb4d8cb1695fc44cdfc208, Git15ce30c6355a11813974fcf42ce688af4bac2825. Frozen provider ABI: 15,818 bytes, SHA256 bc73b6d10a2ace0a4fc055253884657980d38baf4727b6e9cd3ef20206e92576, Git8e90de4e894d73c3e3427bb965d3db3e8e8970a8.

No account, capture, initialization, clock, dispatcher, or EOI is invoked by this adapter. It does not increment a token, ordinal, or leaf sequence.

## Validation order

The capsule contains 32 little-endian u64 words. The generated ABI and normative contract give the entire word table and all four phase clauses. Complete u64 values are used for flags, statuses, context equality, and reserved words.

Validation follows this fixed order:

1. Exact256/800/2328 root lengths, otherwise INVALID.
2. Complete common and per-phase capsule canonical form, otherwise INVALID.
3. Return INCOMPLETE for ARMED or a raw status outside {0,64}.
4. Successful scheduler numeric domain, otherwise INVALID.
5. Required local public header, otherwise INVALID; a valid local IDLE header immediately returns INCOMPLETE.
6. Required retained request, ordinal/token and slot domains, otherwise INVALID.
7. Full-width capsule/header/retained context equality, otherwise STALE.
8. Departure and selected each belong to the fixed two member slots, otherwise INVALID.
9. Write projection112 and invoke original observe once.

Statuses are complete u64 encodings of 0, -22, -11, and -115. The external provider result is returned without narrowing or remapping.

Public H is [0,160), retained R is [160,320), and owner O is [320,800). The old event is compared with R, never with current O6. ACCOUNTED state may already have a selected current member. Complete task/group/incarnation, sequence, owner, and ACCOUNTED canonicality remains the actual original observe entry's responsibility. An early local refusal does not claim those later checks ran.

## Scheduler and phase boundaries

For accepted raw0/64, reason is0, count is3..32, both slots are below count-1, and departure equals prior-owner low5bits. Prior owner is strictly below18446744073709551584 for both STAY and SWITCH. The ready mask contains neither the departing bit nor bits at or above idle.

STAY requires raw64, identical departure/selected, empty ready bits, unchanged after-owner, and ready generation below4294967295. SWITCH requires raw0, distinct members, exactly the selected ready bit, the next-generation owner formula, and ready generation below4294967294. Topology validation returns before the ready helper executes any variable shift.

Four phases preserve the distinction between armed, dispatch return, EOI return, and an outer decision record. EOI-derived terminal is raw on full-u64 EOI zero, otherwise71. Phase4 checks recoverable statuses65/66/69 and fail-stop/frame-result combinations exactly as the contract specifies. Numeric outer return values are never dereferenced. A recorded outer decision is not proof of actual trap or IRET.

## Projection and write effects

Stage112 consists of these 14u64 words:

[1,W4,W5,W6,W7,W8,W9,0,W15,W23,W21,W24,W25,W27].

The public read loan ends after read-only preflight. A work mut loan[0,112) is used for projection and ends before read[0,112) plus mut[112,2328) are borrowed together. All offsets and lengths are literal usize values. The thin export directly calls original observe, ends both loans, and returns the exact result; validation helpers are no longer active across the external call.

| Normal return path | Capsule256 | Public800 | Stage112 | Tail2216 |
| --- | --- | --- | --- | --- |
| Local refusal | Unchanged | Unchanged | Unchanged | Unchanged |
| Provider nonzero | Unchanged | Preserved by original observe | Projection written | Unchanged |
| Provider zero | Unchanged | Only original observe changes it | Projection written | Unchanged |

Original observe never writes its work2216 argument. Stage is not rolled back on provider refusal and may change on replay; whole-work replay preservation is not promised. Original observe decides exact PENDING/ACCOUNTED replay and EOI enrichment, including regression/conflict status. Retained UINT64_MAX ordinal is permitted without computing ordinal+1.

## Source-only evidence and remaining qualification

The self-contained standard-library author emits HIA/ABI deterministically, uses create-only writes, fsync and full-byte readback, rejects optimized Python, and rejects process/native-loader audit events. Function/shape idioms and byte loops are from the pinned rusage-values author; only helper names are changed to dw_. No project module, reference model, compiler, or generated HIA is executed by the author.

Separate static checks inspect SSA, types, blocks, six-word signatures, exact phase and context expressions, status priority, literal disjoint loans, projection, bounded reads, and provider returns. These checks do not establish compiler or native qualification.

The prospective linked graph has six objects. Actual metadata, text, relocations and stack remain to be measured. The fixed standalone stack policy is65536 bytes with3*(measured_bound+8)+4096 required. Prior295 maximum61840 does not qualify this new graph. The separate16384-byte IRQ/task stack is still an integration question.

Open work includes a real f32/f33 return-point writer and capsule lifecycle, trusted CPU/task/group/clock issuance, explicit unresolved-dispatch recovery without silently clearing CAPTURED, cross-profile privileged ABI and IRQ-stack integration, actual new-graph build and ordinary native validation, and full Linux acceptance. Full Linux status remains HOLD.

