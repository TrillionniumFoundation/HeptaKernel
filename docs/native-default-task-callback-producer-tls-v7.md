# Callback observation production and V6 completion

The V7 component constructs the existing V6 callback receipt from an observed
TLS result, the complete original NONBLOCK transport record and the selected
captured authority frame. Its second export calls the unchanged V6 completion
owner directly after successful production. Both public interfaces consume six
machine argument words and use the released ordinary Disjoint profile.

The implementation checks the original captured syscall before interpreting
TLS or transport results. A changed post-TLS RAX cannot select a different
route. Successful receipt construction compares the complete frame, copies the
observed process record and writes every byte of the exact V6 receipt.

## Public roots

| Export | First root | Second root | Third root |
| --- | --- | --- | --- |
| `native_default_task_callback_produce_tls_v7` | read-only observation, 320 bytes | read-only authority, 1408 bytes | mutable V6 receipt, 256 bytes |
| `native_default_task_callback_complete_tls_v7` | read-only observation, 320 bytes | mutable authority, 1408 bytes | mutable workspace, 4352 bytes |

Each root consumes pointer and length. Callers supply stable live mappings;
mutable roots are exclusive and disjoint from all other arguments. Shared
read-only inputs may alias under the original profile contract. The profile
does not dynamically verify external pointer ownership.

The completion workspace contains the original parent's 4096-byte status
supervisor alias followed immediately by a 256-byte private receipt. These are
constant disjoint sibling loans. All producer loans end before completion;
the V6 receipt and status-page loans end before the wrapper returns. No loan,
pointer or buffer is returned or retained.

## Observed-call envelope

All scalar fields are little-endian u64 values. `CBPROD07` is the eight-byte
input magic; the version is 7.

| Offset | Bytes | Value |
| ---: | ---: | --- |
| 0 | 8 | `CBPROD07` |
| 8 | 8 | Version 7 |
| 16 | 8 | Actual complete TLS-frame adapter result |
| 24 | 8 | Captured authority serial |
| 32 | 8 | Captured authority slot, 0 or 1 |
| 40 | 8 | Actual complete User-view/NONBLOCK wrapper result, or full-width -115 when uncalled |
| 48 | 16 | Zero reserved words |
| 64 | 160 | Complete observed raw syscall frame |
| 224 | 32 | Complete observed original process record |
| 256 | 64 | Original `UCNBTR01` observation copied from context bytes 122816–122879 |

This envelope is a fixed caller's staging format. The fixed physical caller
must pass its actual result variables and copy the original observations while
the captured raw frame, context, authority and task lifetime remain exclusive.
The ordinary component checks consistency of supplied observations; it cannot
authenticate their physical execution or determine whether a caller invented
them. The existing full User-view wrapper and TLS frame adapter remain the
required producers for a later physical integration.

## Admission and publication

Shape errors return full-width -22 before any payload read. Envelope magic,
version, reserved words, nonzero serial, selected slot and authority phase
are checked next. The envelope serial and slot must equal authority words 16
and 24. The authority phase at word offset 56 must be 3 or 8; these binding
errors return -5.

TLS results outside canonical 0 and 1 propagate unchanged as full u64 values.
For canonical results, the selected captured frame at authority offset 320
or 480 determines the route. The predicate is `LOW32(RAX) == 158` and
`LOW32(RDI)` equal to 4097 or 4098.

Handled TLS requires result 0, authority phase 8 and an uncalled wrapper
result of full-width -115. The prior context tail can still contain an older
transport observation; it is ignored on this route. The producer itself writes
both V6 bridge/end fields as the exact -115 sentinel. The actual physical
caller must skip the bridge after a handled TLS result.

Delegation requires TLS result 1. The original 64-byte transport record must
have its exact magic/version, preserve the original full-width captured syscall
number and agree with the actual wrapper result. A completed invocation needs
stage 3, begin result 0, canonical zero-extended u32 bridge, and equality of
the full end, final and wrapper results. A nonzero end that differs from the
bridge propagates unchanged. A false zero end, stale wrapper result or
noncanonical bridge is a protocol error (-71).

The expected successful bridge/end value is 0 in phase 8 and 16 in phase 3.
Other nonzero bridge values propagate unchanged; zero in the terminal phase
is a protocol error. A valid stage-1 begin refusal requires a nonzero actual
begin/final/wrapper result and untouched bridge/end -115 sentinels. That begin
result propagates unchanged and no receipt is published.

Finally, phase 8 permits only the eight-byte RAX slot to differ from the
captured frame. Phase 3 requires all 160 bytes to match. A mismatch returns -5.
On success the producer writes the complete V6 header, raw160 and process32,
then writes `DTCBRC06` last. Every refusal preserves all three complete roots.
Repeated standalone production may overwrite an existing receipt under the
exclusive-call contract. A caller must check the return status before using a
receipt; an old receipt is deliberately preserved after refusal. This is not
concurrent or crash-atomic publication.

## Direct completion and partial failures

The completion export first calls this same producer. On success it calls
`native_default_task_callback_route_tls_v6` with the actual produced receipt,
the same authority and the original parent's status page. V6 keeps its original
legacy completion, exit cleanup and parent-wake providers. Successful standalone
production does not mutate the authority or complete a pending syscall.

A production error returns before V6, preserving authority and workspace.
After successful production the receipt remains published even if an original
V6 provider refuses. Original provider partial writes are retained. In the
cleanup/wake failure case, the completed child cleanup remains visible, the
original wake error -95 is returned, and retry refuses with -5. The caller must
fail stop rather than reuse a partially completed operation. A second successful
completion is prevented by the original authority phase transition.

## Native graph and qualification

The five complete objects are the original terminal/wait provider, raw wait4
adapter, TLS PIT authority, V6 route completion owner and new V7 producer.
All original sources are recompiled unchanged with the released Disjoint
compiler. The graph has 25 ABI records, eight external calls and only ordinary
`.hia.abi` contracts. The unchanged native TLS prelink gate admits all five
objects before sealed descriptors are passed to the linker.

The build binds every object text byte, all eight declared rel32 fields,
exports, metadata and loaded shared text. It compiles each object twice with
an empty PATH and requires byte-identical output. The complete original
compiler validator dependencies, including paths read from its report, are
included in the input snapshot.

| Export | Decoded maximum | Required under original `3 × (maximum + 8) + 4096` rule | Capacity |
| --- | ---: | ---: | ---: |
| Produce V6 receipt | 7752 bytes | 27376 bytes | 65536 bytes |
| Produce then complete V6 | 19144 bytes | 61552 bytes | 65536 bytes |

These bounds cover the complete ordinary graph. An actual kernel callback
prefix, privilege transitions, caller roots and syscall-stack placement require
their own image-bound measurement.

The production corpus executes 3832 native calls: 1892 standalone productions
and 1940 direct completions. It compares every byte of all three backing roots
and their complete accessible mappings against independent byte expectations.
The compared mappings total 55033856 bytes. Read-only roots have real OS write
protection; each full backing allocation ends at a PROT_NONE page, and its
16-byte owned tail beyond the declared view remains intact. The corpus retains 63 calls
on preceding live allocations, including repeated production, refused reuse,
duplicate completion and original partial cleanup/wake failure.

It exercises both task slots; both SET operations; high syscall/option bits;
post-TLS results that resemble syscall numbers; delegated and terminal routes;
every byte of the 320-byte observation; every authority word; malformed shapes;
full-width results; original-number binding; and refusal precedence. A further
36 production calls supply three inaccessible pointers and wrong lengths,
including high-bit lengths, proving shape refusal precedes payload access.
The final production total is therefore 3868 native calls.

Three separately compiled incorrect implementations are detected in three
additional calls: omitted capture binding, omitted non-RAX frame comparison
and truncation of the actual u64 end result to 32 bits. They are admitted and
linked as separate control graphs and receive no production success credit.
Their complete compiled source, native objects, loaded text and observations
remain in the retained evidence. The production build uses ten subject compiler
invocations and one gate compiler invocation; the controls add three subject
and three gate compiler invocations, seventeen total for the final campaign.

Saved replay reconstructs the complete case catalog, input and output bytes,
mapping hashes, guards, reused addresses, native boundary journal, protected
shape corpus, all three compiled controls and exact counters. It rechecks the
original compiler, source snapshot, linked text and stack bounds. Saved replay
loads no subject and performs zero new native, compiler or guest executions.

## Reproduction

Restore the released production toolchains with
`tools/restore_hia_production_runtime_toolchains_v1.py`, then use a fresh output
root outside the checkout:

```sh
make -f tools/default_task_callback_producer_tls_v7.mk \
  default-task-callback-producer-tls-v7-all \
  DT_CB_PRODUCER_V7_ROOT=/tmp/heptakernel-callback-producer-v7 \
  DT_CB_PRODUCER_V7_CORE_COMPILER=/absolute/toolchains/profiles/core/native-compiler-rebuilt-2 \
  DT_CB_PRODUCER_V7_DISJOINT_DIR=/absolute/toolchains/profiles/disjoint
```

The all target sequences source checking, complete native construction, host
execution and saved replay even under `make -j`. Individual Make targets expose
the same steps. Existing output roots are refused so earlier attempts remain
separate evidence.

The earlier R1 corpus and R2 extended corpus retain their original reports.
The final build additionally snapshots nine original compiler-validator files
read indirectly through its preserved report. Those source-closure additions
change no HIA byte, object, behavior expectation or stack policy; the final
campaign rebuilds and executes on its own complete frozen input set.

The component supplies ordinary observation production and direct completion.
Actual privileged TLS, full User-view bridge execution, default selected-frame
return, per-task physical/VFS initialization, IRQ exclusion, task leases and
the actual default image remain separate integration requirements. This campaign
performs zero privileged calls and zero guests. Default runtime selection and
whole-Linux acceptance remain unchanged; full acceptance is `HOLD`.
