# Additive TLS PIT task authority v3

This component adds an ordinary HIA authority for capturing a retained task's
PIT interrupt and choosing the next runnable task. It preserves the original
TLS authority's seven exports, all 46 function bodies, `DTATLS02` magic,
version-2 layout, 256-byte configuration and 1,408-byte authority root.
It adds two exports and one private hardware predicate. The original wait,
exit, cleanup, wake, syscall dispatch and selected-frame bodies remain exact.

The four-object native graph and the ordinary host campaign **pass**. The host
executes 2,537 actual native calls, including all 362 original authority cases,
and compares every byte of twelve roots, their allocation tails and guards.
This component's qualification executes no privileged provider and no guest.
It does not authenticate a supplied witness as actual hardware state. Default
runtime integration remains false and full Linux acceptance remains `HOLD`.

## Capture, transfer and scheduling contract

| Entry | Roots | Result and mutation |
| --- | --- | --- |
| `native_default_task_pit_capture_tls_v3` | Read-only raw frame 160 bytes; read-only hardware/owner witness 1,520 bytes; mutable authority 1,408 bytes | On success returns zero, saves all 160 frame bytes, increments the authority serial once and enters captured phase 6. The selected task remains the interrupted task. |
| `native_default_task_pit_schedule_tls_v3` | Mutable authority 1,408 bytes | Requires phase 6. Selects the other slot only when it is `RUNNABLE`; otherwise retains the current slot. Calls the original selection helper and returns slot zero or one without incrementing the serial. |
| Preserved `native_default_task_selected_frame_tls_v2` | Mutable authority 1,408 bytes; read-only retained transfer state 3,584 bytes | Returns the selected frame address only when the original authority and ACTIVE transfer-state gates agree. |

Capture first checks exact root shapes, the complete original authority and
stable selected phase, then refuses a saturated serial with full-width `-75`.
It checks the complete IRQ witness and raw return frame before writing any
authority byte. Shape errors return `-22`; invalid stable state, witness or
frame returns the original full-width error, normally `-5`. A refused capture
leaves all roots unchanged. A serial at `UINT64_MAX - 1` can advance to
`UINT64_MAX` once, and the following capture is refused without wrapping.

The IRQ frame check deliberately uses the original nonsyscall frame mode.
Interrupted RCX and R11 are ordinary saved registers, so arbitrary values are
accepted. A valid user RSP need not be aligned. RIP, selectors, privilege,
user-stack bounds and allowed return flags still satisfy the original checks.

For a switch, the protected coordinator must preserve this order:

1. Capture the actual IRQ frame while the interrupted slot is still selected.
2. Observe the interrupted task through the additive IRQ transfer entry.
3. Schedule the runnable destination using the captured authority.
4. Prepare the retained transfer and execute the original real TLS snapshot,
   FS restoration and GS restoration providers, with their existing receipts.
5. Install the destination address-space root and admit the actual destination
   through the additive IRQ activation entry.
6. Obtain the scheduled frame through the unchanged selected-frame gate before
   returning to user mode.

The supplied continuous host histories keep capture, original-slot observe,
schedule, restore/activate and gated return explicit. Selection is provisional
until restoration and destination activation succeed. No scheduler result
alone authorizes a hardware return.

If the other task is not runnable, the coordinator skips transfer observation
and restoration. Schedule retains the current slot. The existing ACTIVE gate
accepts a current transfer whose last authority serial is no greater than the
new capture serial. Blocking wait and child exit histories exercise this path
using states produced by the unchanged native wait and cleanup providers.

A second capture in phase 6 and a second schedule after stable selection are
refused. Phase 6 is intentionally shared with the original syscall capture
protocol to preserve the layout; a protected fixed wrapper must bind the
operation to the appropriate dispatch or PIT scheduling entry.

## IRQ witness layout

The first 112 bytes are the actual IRQ observation. The remaining bytes bind
that observation to the complete current TLS owner and protected pair-transfer
configuration. No truncated owner cache is accepted.

| Byte offset | Size | Required value or source |
| --- | ---: | --- |
| 0 | 8 | Observation version 1 |
| 8 | 8 | IRQ kind 2 |
| 16 | 8 | Actual CR3 equals the interrupted slot's configured root |
| 24 | 8 | Actual TSS.RSP0 equals the configured IRQ stack top |
| 32 | 8 | Actual TSS.IST1 equals the configured IST top |
| 40 | 8 | Task register selector 32 |
| 48 | 8 | Actual active kernel GS equals the configured descriptor |
| 56 | 8 | Actual inactive user GS matches the complete current owner |
| 64 | 8 | Actual FS base matches the complete current owner |
| 72 | 8 | Raw IRQ frame address is IRQ stack top minus 160 |
| 80 | 8 | Direct callback entry RSP is IRQ stack top minus 168 |
| 88 | 8 | Kernel RFLAGS has fixed bit 1 set and IF/DF clear |
| 96, 104 | 8 each | Actual FS and GS selectors are both zero |
| 112 | 1,280 | Complete current TLS owner work root |
| 1,392 | 128 | Complete protected retained-pair transfer configuration |

The callback entry observation precedes its own prologue. The raw-to-entry
difference is the return address pushed by the existing indirect callback
call. The additive transfer object uses a separate 128-byte witness: IRQ
version **2** at offset zero, CPU **0** at offset eight and the same actual
IRQ stack geometry. Its offset-eight CPU field is not the authority witness's
kind field. The original transfer SYSCALL entries retain witness version 1
and their original geometry.

## Native implementation and admission

The graph contains the complete additive authority object, unchanged raw wait
object, unchanged task-terminal object and complete additive IRQ-aware TLS
pair-transfer object. It uses no substituted provider and no partial object.
Each object is compiled twice with an empty `PATH`; each pair is byte-identical.
The original native admission gate admits four objects, 27 ABI records and
four resolved external calls in provider-before-caller order `[2, 3, 1, 0]`.

| Object | SHA-256 |
| --- | --- |
| TLS PIT authority | `6c2ce2962d2c1c9f1364e680b90efe1f5180a49660d49ed2372c5b9e70a43af0` |
| Raw wait | `f557704e5670b4948b1383f26308d6e42bf80cb60e1c2918e82f83b0d7e68450` |
| Task terminal | `dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb` |
| IRQ-aware TLS pair transfer | `6e540a9fa8992f80df0ad9a8406213d09de3ee71e1f124b92f2ac0d0a33f7a36` |

All 23 exported paths pass the unchanged standalone stack policy. The maximum
required reservation remains 53,872 of 65,536 bytes. PIT capture requires
41,200 bytes and PIT scheduling 40,288 bytes under that policy. These figures
include the existing call-return debt and reserve calculation; they do not
replace a combined privileged guest stack proof.

The complete linked text is inspected before loading it into the host. The
check rejects privileged or system-transition instructions, and the library
contains no original privileged TLS provider. The host binds the complete
library, metadata and source inputs and checks loaded native text before and
after the campaign.

## Ordinary host results

| Observation | Count |
| --- | ---: |
| Actual native calls / complete saved call records | 2,537 / 2,537 |
| Accepted / refused data controls | 1,004 / 1,533 |
| Preserved original authority cases | 362 |
| Calls in continuous IRQ switch histories | 296 |
| Calls in continuous IRQ retain histories | 58 |
| Calls retaining the same root allocations | 554 |
| Complete compared backing bytes | 36,979,312 |
| Complete compared guard bytes | 3,896,832 |
| Logical selections of another task / current task | 223 / 6 |
| Selected-frame gate refusals | 347 |
| Privileged-provider calls / actual interrupts / actual task transfers | 0 / 0 / 0 |

Four continuous pair histories cover nonzero bases, one zero base, shared
bases and boundary base/generation values. They exercise sixteen complete
ordinary IRQ transfer cycles. The 223 accepted logical switch decisions also
include independent control cases and must not be described as 223 actual
task transfers. The six retain decisions follow original native wait or exit
state transitions and retain the complete existing transfer state.

Cases cover every hardware and authority word, shape errors, invalid frames
and flags, duplicate capture/schedule, old/new witness mixing, full incoming
owner drift, full-width provider failures, serial saturation and preservation
of interrupted RCX/R11 and valid unaligned RSP. All twelve roots, including
unused roots and allocation padding, are compared for every call. Refusals
cannot silently mutate a neighboring root.

The native R2 and host R1 reports retain separate complete source closures:
281 native inputs and 284 host inputs. A separate saved verification process
rechecks all recorded calls without executing another subject call. The
historical native R1 stopped on an assertion before the first object compile;
the builder used an underscore where its existing compile helper required a
hyphen. That failed attempt remains FAIL and is retained separately. Native
R2 is the successful build after correcting the builder's output role names.

## Reproduction

Run from the repository root with assertions enabled and explicitly qualified
Core and disjoint compiler paths. Every build or host output directory must
be fresh. The original compiler release locks and their admission dependencies
remain prerequisites.

```sh
make -f tools/default_task_tls_authority_pit_v3.mk default-task-tls-authority-pit-v3-all \
  DT_TLS_PIT_V3_ROOT=build/default-task-tls-authority-pit-v3-fresh \
  DT_TLS_PIT_V3_CORE_COMPILER=/absolute/path/to/core/native-compiler \
  DT_TLS_PIT_V3_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler
```

The aggregate target orders source checks, native compilation, ordinary host
execution and saved replay sequentially, including with `make -j`. Each stage
has a separate entry:

| Target | Work |
| --- | --- |
| `check-default-task-tls-authority-pit-v3-source` | Exact source/ABI derivation, 46-body preservation and original 362-case prefix preservation; no native execution. |
| `build-default-task-tls-authority-pit-v3-native` | Eight actual compiles, complete graph admission, ordinary-text inspection and all 23 stack paths. |
| `test-default-task-tls-authority-pit-v3-host` | Actual ordinary native campaign against the supplied native report. |
| `verify-default-task-tls-authority-pit-v3-saved` | Original strict native and complete saved host verification; no additional subject execution. |

The retained paths can be checked with:

```sh
make -f tools/default_task_tls_authority_pit_v3.mk verify-default-task-tls-authority-pit-v3-saved \
  DT_TLS_PIT_V3_NATIVE_REPORT=/tmp/heptakernel-default-task-tls-pit-v3-native-637657-r2/report.json \
  DT_TLS_PIT_V3_HOST_REPORT=/tmp/heptakernel-default-task-tls-pit-v3-host-637657-r1/report.json
```

The [validation directory](../validation/default-task-tls-authority-pit-v3-20261222/README.md)
contains complete original build/host artifacts, the preserved failed attempt,
source identities, archive member identities and full byte-for-byte archive
readback. Original reports keep their original absolute paths and frozen input
copies. Reproduction in another checkout or location requires a fresh run;
changing an original report would invalidate its evidence.

## Remaining integration boundary

Actual nonzero-TLS IRQ entry, protected actual witness production, real FS/GS
restoration, destination CR3 activation, selected-frame return and user-mode
continuation need their separate privileged guest qualification. Same-task
IRQ retention currently has ordinary host qualification in this component.
NMI and nested entry, SMP, migration, physical task/root lifetimes, default
runtime dispatch and broader Linux behavior remain outside this batch.
