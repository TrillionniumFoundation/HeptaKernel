# Captured TLS routing for ordinary COMPLETE V6

This additive component distinguishes the original TLS frame adapter's actual
delegation result `1` from its completed-handler result `0`. Its decision is
bound to the **original captured frame** in the selected authority slot. The
consumer preserves the original legacy finish, exit cleanup and parent wake
providers. [COMPLETE V5](native-default-task-callback-complete-tls-v5.md) and
the separate V4 RETURN source, ABI and evidence remain unchanged.

The main native graph, the full-root host campaign and the ordinary producer
boundary have passed. This is a qualified ordinary component, not adoption by
the default runtime. `default_runtime_connected=false`; the original runtime
101 remains unchanged and full Linux acceptance remains **HOLD**.

## Receipt and admission

`native_default_task_callback_route_tls_v6` takes three disjoint views:
`readbuf receipt[256]`, `mutbuf authority[1408]`, and
`mutbuf parent_status_supervisor_alias[4096]`. Those views consume six machine
argument words. A zero return is a completion **status**, not a task action or
selected frame pointer. The separate RETURN owner remains responsible for
return publication.

The receipt uses little-endian 64-bit words:

| Offset | Meaning |
| --- | --- |
| 0 | Magic `DTCBRC06` |
| 8 | Version `6` |
| 16 | Exact nonzero captured authority serial |
| 24 | Exact interrupted/current slot, `0` or `1` |
| 32 | Actual bridge result widened from its declared `u32`, or uncalled sentinel |
| 40 | Actual TLS frame result as full `u64` |
| 48 | Actual original NONBLOCK end result as full `u64`, or uncalled sentinel |
| 56 | Route `1` for bridge delegation; route `2` for handled TLS |
| 64–223 | Complete observed raw syscall frame, 160 bytes |
| 224–255 | Original process record, 32 bytes |

The SET predicate is copied from the original `tf_is_set` function, with only
the function and read-helper names changed. It requires both
`LOW32(captured RAX) == 158` and
`LOW32(captured RDI) in {4097,4098}`. The raw frame comes from authority offset
320 for slot 0 or 480 for slot 1. Receipt RAX may already contain a Linux result;
it is never used to choose the route. Other `arch_prctl` operations delegate.

| Route | Required actual TLS result | Captured predicate | Bridge/end requirements | Authority phase |
| --- | --- | --- | --- | --- |
| Bridge (`1`) | `1` | False | Canonical widened `u32` bridge; end equals that full value | `8` for legacy completion or `3` for cleanup |
| Handled TLS (`2`) | `0` | True | Both exactly full-width `-115` (`18446744073709551501`), meaning uncalled | Exactly `8` |

A handled receipt calls the unchanged original legacy finish with its
documented successful-handler status `0`. It does not call bridge, NONBLOCK,
exit cleanup or wake. The original provider validates all 152 non-RAX frame
bytes and publishes the returned RAX under its existing rules.

A bridge receipt retains V5's exact canonical bridge/end comparison. Legacy
completion expects bridge/end `0`; exit cleanup expects bridge/end `16`.
An exit additionally requires all 160 raw bytes to equal the captured frame,
then calls the original process cleanup check. Child completion invokes the
original wake when that provider publishes the wake phase. Parent completion
leaves the original halt action. Cleanup/wake failures retain their full-width
return values and any already-published state; they require fail-stop without
retry or reuse.

Admission order is explicit:

1. Exact view lengths; otherwise `-22` before payload access.
2. Receipt version/magic, captured serial/slot and phase; otherwise `-5`.
3. TLS results other than canonical `0` and `1` propagate unchanged as `u64`.
4. Canonical TLS result, route and captured predicate must agree; otherwise
   `-71` before writes. Handled TLS also requires phase `8`.
5. Handled TLS requires both uncalled sentinels. Bridge routing checks `u32`
   width, exact full-width NONBLOCK end equality, and bridge/phase agreement.
6. Original provider checks and transitions execute in their existing order.

For bridge routing, a mismatched nonzero end propagates unchanged. A false
zero end for an exit is `-71`, as is a noncanonical widened bridge. A wrong
route requires the fixed caller to stop; the ordinary receipt cannot establish
the identity or past execution of a physical producer.

## Native construction

The deterministic author checks the unchanged V5 source and ABI, retains its
three helper bodies with definition/reference renames, retains the original
provider calls, and adds captured-route admission. The SET predicate is an
exact renamed derivation of `src/disk_init_tls_frame_admit.hepta`.

The qualified main library contains five complete objects: the original task
authority, raw wait, task terminal and transfer objects, plus the new V6 caller.
The admitted graph has **31 ABI records, 7 external calls and 24 exports**.
The four prior objects are compared byte-for-byte. Whole `.text`, declared
relocations and complete ABI metadata are bound to the final shared library.

A second, separate library contains the unchanged closed TLS admission object:
two exports, two ABI records, no imports or external calls. It contains
`native_tls_frame_prepare` and `native_tls_frame_finish`; the new boundary
executes only prepare. No privileged TLS object is loaded for the host proof.

Each of the two compiled subject objects was compiled twice with an empty
`PATH`, with identical output. Each graph also compiled its original locked
admission gate once: **four subject compiler invocations plus two gate compiler
invocations, six total** in successful native R2. The two gates executed once
each during construction. The retained authority and NONBLOCK objects were
not recompiled by the behavioral campaigns.

The unchanged stack analyzer and `3 × maximum + 4096` policy report:

| Graph | Checked exports | Required stack | Original capacity |
| --- | ---: | ---: | ---: |
| Main route COMPLETE | 24 | 57,664 bytes | 65,536 bytes |
| Closed original TLS admission | 2 | 29,680 bytes | 65,536 bytes |

These are separate graph bounds. They do not establish a future full paired
callback or combined privileged wrapper stack bound.

Historical native R1 stopped on its first compile because added blocks reused
SSA spellings. The author now deterministically gives every added block value
a unique function-wide spelling. That failed invocation produced no ELF and
ran no subject. Its input, empty compiler outputs and failed report are retained
as diagnostics. Across the retained failed and successful native attempts there
were seven compiler invocations, of which six belong to the successful build.

## Executed evidence

The host campaign executed **5,626 actual ordinary native calls**, with 1,520
accepted calls and 4,106 refusals under the operation-specific success rules.
There were 5,229 COMPLETE calls, including 584 accepted bridge receipts and
572 accepted **supplied-data** handled-TLS receipts. Those 572 receipts are not
claims of privileged TLS execution.

The campaign includes repeated completion/duplicate refusal histories for both
slots; both SET operations and high input bits; other `arch_prctl` operations;
post-TLS RAX values that resemble syscall numbers; every receipt byte; all
authority words; route/status/phase and error precedence; exact sentinel
widths; full exit cleanup/wake/reap histories; and partial cleanup/wake failure.
Each call compares all 13 backing roots and their guards. The report counts
83,624,864 post-call payload bytes and 9,361,664 post-call guard bytes; complete
pre-state payloads and guards are also checked. It retains 536 calls using the
same allocations and proves 66,170 backing allocations mutually disjoint.

The separate boundary executes **421 actual ordinary native calls** in 105
histories, comparing all 17 roots before and after every call:

| Executed export | Calls | Scope |
| --- | ---: | --- |
| Original TLS prepare | 105 | 72 actual delegations, 4 pending SET preparations, 20 full-width provider errors, 9 shape refusals |
| Original NONBLOCK begin | 72 | Actual zero result required before the supplied bridge transition |
| Original NONBLOCK end | 72 | Actual full-width result written into the completion receipt |
| New route COMPLETE | 172 | 72 accepted delegated receipts, 20 actual prepare errors forwarded, 80 fabricated-status refusal controls |

The harness writes actual prepare/end return variables directly into the
receipt and copies its raw160 from the same post-end buffer. Saved replay
rechecks these producer dependencies. The 72 controls that manufacture TLS0
for a delegated request refuse with `-71`; eight false-zero exit-end controls
also refuse. Four actual prepare0 results stop with pending work and execute
neither bridge/NONBLOCK nor COMPLETE. Prepare0 alone is not a successful TLS
frame completion.

The boundary compares 117,354,592 pre/post payload bytes and 1,832,192 pre/post
guard bytes, with 1,785 mutually disjoint backing allocations. The full bridge
output, process record and initialized TLS work remain explicitly supplied.
Actual full bridge, FD cleanup, privileged TLS, full TLS-frame adapter and guest
executions in these two campaigns are all zero. Internal provider/helper calls
are not separately counted as new outer native calls.

### Strict saved receipt binding

The original native/host/boundary saved verifiers remain unchanged. A separate
saved checker retains those gates and additionally reconstructs both stored
admission receipt dictionaries from the exact locked source, compiler identity,
object, compiler output and whole shared text. It requires exact receipt-field
equality and rejects a mutation of every field for both graphs: 14 controls.
It does not load or execute native code. Saved replay adds zero compiler,
native admission, subject or guest executions.

## Reproduction

Compiler recovery and the complete original authority/NONBLOCK prerequisites
are explicit; the Make fragment does not silently rebuild different providers.
The retained compiler identities are the pinned Core compiler
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`
and Disjoint compiler
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.
Use a fresh output root because build and host commands refuse existing output
directories.

```sh
make -f tools/default_task_callback_route_tls_v6.mk \
  default-task-callback-route-tls-v6-all \
  DT_CB_ROUTE_TLS_V6_ROOT=/home/agent/reproduce-callback-route-v6 \
  DT_CB_ROUTE_TLS_V6_AUTHORITY_REPORT=/tmp/heptakernel-default-task-tls-pit-v3-native-637657-r2/report.json \
  DT_CB_ROUTE_TLS_V6_NONBLOCK_REPORT=build/callback-complete-v5-nonblock-native-637657-r2/report.json
```

The `all` target runs source checking, native construction, host execution,
ordinary boundary execution and strict saved verification sequentially even
under `make -j`. The build produces the separate original TLS admission library
as well as the main route graph. Source checking alone executes no native code.

To replay the retained results, restore the exact paths and source bytes in
the evidence manifest, then run:

```sh
make -f tools/default_task_callback_route_tls_v6.mk \
  verify-default-task-callback-route-tls-v6-saved \
  DT_CB_ROUTE_TLS_V6_NATIVE_REPORT=/home/agent/heptakernel-callback-route-v6-native-637657-r2/report.json \
  DT_CB_ROUTE_TLS_V6_HOST_REPORT=/home/agent/heptakernel-callback-route-v6-host-637657-r1/report.json \
  DT_CB_ROUTE_TLS_V6_BOUNDARY_REPORT=/home/agent/heptakernel-callback-route-v6-boundary-637657-r1/report.json \
  DT_CB_ROUTE_TLS_V6_SAVED_RECEIPT=/home/agent/replayed-callback-route-v6.json
```

The reports contain exact source closures: 299 inputs for native R2, 304 for
host R1 and 328 for boundary R1. Replay intentionally refuses changed inputs,
objects, loaded-text evidence, traces, guards or report semantics. The additive
strict checker is separately bound without rewriting these frozen reports.

## Remaining production work

The physical wrapper must invoke the original TLS frame adapter first and
preserve its actual `u64` result. Delegation1 leaves raw160 unchanged before
entering the complete original User-view/NONBLOCK bridge. A bridge receipt must
come only from a completed wrapper record with actual begin0 and final stage3;
begin refusal leaves bridge/end uncalled and requires fail-stop. Handled TLS0
must skip that bridge and supply exact uncalled sentinels. Ordinary consumer
checks do not authenticate those observations.

Both task contexts still need the actual complete VFS/FD/User-view state and
correct private physical aliases under their selected CR3 roots. Pending
syscall runtimes must finish exactly once after the corresponding frame becomes
eligible to return. Child exit must retain the established old-slot observe,
cleanup/wake, TLS restore, CR3 change, hardware witness, activation and parent
RETURN order. The singleton's old callback finish cannot be run first and then
followed by the paired RETURN. A combined whole-object/profile admission and
the complete callback/IRQ stack analysis remain required for that integration.

No syscall coverage row, whole-Linux acceptance gate or default runtime
selection is changed by this component.
