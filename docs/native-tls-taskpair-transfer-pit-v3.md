# Native retained-pair TLS transfer with IRQ observation

The additive PIT v3 transfer component is **native-built and ordinary-host
qualified**. Its campaign executes 2,202 actual native calls, preserving all
1,858 original v2 cases and adding 344 cases for IRQ observation/activation and
their continuations. These calls use controlled ordinary records. They execute
no privileged TLS provider, restore no hardware TLS state and perform no real
task switch. Default runtime adoption remains false; full Linux acceptance
remains `HOLD`.

The [complete evidence](../validation/tls-taskpair-transfer-pit-v3-20261222/README.md)
retains the actual native R2 build, host R1 campaign, original native R1 failure,
independent review, full roots/guards and saved-replay outputs. The earlier
fixed two-root [PIT guest](native-default-task-pit-guest.md) is separate evidence
and does not supply nonzero-TLS execution credit for this component.

## Additive implementation and original preservation

`src/tls_taskpair_transfer_pit_v3.hepta` preserves every byte of the original
22 function bodies in `src/tls_taskpair_transfer_v2.hepta` and all seven
original exports. Its only new bodies are:

| Function | Change |
| --- | --- |
| `tp_irq_hardware_valid_v3` | Original hardware predicate with explicit IRQ witness-version and stack-geometry substitutions. |
| `native_tls_taskpair_observe_irq_v3` | Original observe body with the new function name and IRQ hardware predicate. |
| `native_tls_taskpair_activate_irq_v3` | Original activate body with the new function name and IRQ hardware predicate. |

The original transfer source remains pinned at SHA-256
`fd6816bdf1fb225f4c2e7c01f529f5998ae8291bbde035f34519b42334e0574d`.
Independent review reconstructs its complete original bytes by reversing the
export-list extension and removing only the three appended bodies. The author
records every preserved and derived body in
`compatibility/tls-taskpair-transfer-pit-v3-abi.json`.

The added native object is an alternative expanded transfer object in an
explicit candidate graph. Its seven shared exports mean it must not be linked
alongside the original transfer object under those same names. This work
preserves original source bodies and behavior; it does not claim that the
expanded object is byte-identical to the smaller original object.

The retained config and state versions remain **2**. The new ABI artifact
version is **3**. Both syscall observation/activation exports still consume
their original version-1 witness and geometry; they reject the new IRQ witness.
The new IRQ exports reject the old syscall witness.

## IRQ witness and public interfaces

```text
native_tls_taskpair_observe_irq_v3(witness:readbuf128,
                                 state:mutbuf3584) -> status:u64

native_tls_taskpair_activate_irq_v3(incoming:readbuf1280,
                                  witness:readbuf128,
                                  state:mutbuf3584) -> status:u64
```

The complete 128-byte witness contains sixteen full-width words:

| Offset | Meaning and required binding |
| ---: | --- |
| 0 / 8 | IRQ witness version 2 / CPU 0 |
| 16 | Actual CR3 for the bound current or destination slot |
| 24 | Actual active kernel GS base, equal to the protected config |
| 32 / 40 | Actual FS base / inactive user GS base |
| 48 / 56 | Actual FS / GS selectors, both zero in this contract |
| 64 | Kernel RFLAGS: fixed bit 1 set, IF and DF clear |
| 72 / 80 | Actual TSS.RSP0 / TSS.IST1 |
| 88 | Actual TR selector, 32 |
| 96 | Original raw IRQ frame address, `config.irq_stack_top - 160` |
| 104 | Direct IRQ callback entry RSP, `config.irq_stack_top - 168` |
| 112 | Protected authority capture serial |
| 120 | Logical authority-selected slot |

The IRQ helper changes the original predicate in exactly four places: witness
version 1 becomes 2; both raw/callback stack lookups change from the config's
syscall-top field to its IRQ-top field; callback stack debt changes from 224
to 168 bytes. All remaining CR3, descriptor, selector, flag, TLS range, TSS,
slot and serial checks are unchanged. The protected configuration already
requires the stack top to be at least 1,310,720 bytes, so the fixed 160/168-byte
subtractions cannot underflow.

This 128-byte TLS witness has a different layout from the 112-byte zero-TLS
PIT authority witness. A future privileged producer must construct this exact
record from actual hardware and the same protected capture serial/slot. The
ordinary component cannot authenticate the origin of supplied numbers. On
activation, the raw-frame address and entry RSP still identify the original
interrupt entry; a nested helper's current RSP cannot substitute for that
saved observation.

## State transitions and refusal behavior

The existing seven-stage protocol remains intact:

| Stage | Required evidence and resulting phase |
| --- | --- |
| IRQ observe | Require ACTIVE current task, fresh capture serial and actual current IRQ witness; retain the whole witness and enter CAPTURED with the other slot as target. |
| Prepare | Validate both complete protected owners against the retained task/incarnation/epoch/config; match outgoing TLS to the captured observation and freeze both 1,280-byte owners. |
| Snapshot ready | Consume the full-width snapshot status and complete fresh snapshot; enter SNAPSHOT_READY only when they match the expected current values. |
| FS finish | Consume the unchanged FS provider's full-width zero status and all sixteen receipt words; enter FS_APPLIED. |
| GS finish | Consume the unchanged GS provider's full-width zero status and all sixteen receipt words; enter TLS_READY_AWAITING_CR3. |
| Destination root installation | A separate guarded privileged operation installs the destination CR3. The ordinary transfer component does not perform this operation. |
| IRQ activate | Require the complete frozen incoming owner, its exact TLS values, actual destination witness and the same capture serial; advance the nonwrapping transfer serial and return to ACTIVE for that slot. |

The independent authority capture serial must increase on observation and
remain equal through activation. It is distinct from the transfer serial,
which advances only after successful activation. Restore does not change a
task's incarnation, ownership epoch or TLS generation. All original task-owner
bytes remain frozen across the transfer.

Both new entries check exact declared lengths before reading payloads. A shape
refusal returns full-u64 `-22` without mutation. Observation refuses a stale
witness with `-116`, and exhausted transfer capacity with `-75`, before any
write. Wrong phases and already-failed states retain the original `-16` and
`-5` rules. An activation mismatch after the restore attempt publishes FAILED,
full-u64 `-116`, and `partial_write_possible = 1`; it cannot return to user
execution. There is no retry, rollback or recovery API in this component.

Observe IRQ only when another protected task is RUNNABLE. If the current task
must remain selected, keep the transfer state ACTIVE and bypass this pair
restore sequence. A later selected-frame gate must require an ACTIVE transfer
state matching the actual authority destination. The complete coordinator must
enforce this rule together with capture, scheduling and hardware restoration.

## Actual native and host evidence

The pinned disjoint compiler emits two byte-identical 69,944-byte objects with
empty PATH. The object SHA-256 is
`6e540a9fa8992f80df0ad9a8406213d09de3ee71e1f124b92f2ac0d0a33f7a36`.
The original admission gate accepts one object, nine complete ABI records and
zero external calls under the unchanged 24-object and 1,024-record limits.
All nine complete export graphs pass the original standalone stack analysis.
The maximum is prepare: 10,712 measured bytes, requiring
`3 * (10,712 + 8) + 4,096 = 36,256` bytes within the fixed 65,536-byte budget.

The host binds all **65,815 native text bytes**, complete ABI metadata and all
nine exported symbols into the loaded shared library. It rejects privileged
instructions and rereads the loaded text before and after the campaign. Normal
allocated roots and guards remain live across declared continuations; synthetic
provider records are injected explicitly and recorded separately from native
results.

| Actual host observation | Count |
| --- | ---: |
| Native calls | 2,202 |
| Original v2 cases / added cases | 1,858 / 344 |
| Accepted / refused ordinary data controls | 251 / 1,951 |
| Calls on retained allocations | 192 |
| Complete backing bytes / guard bytes checked | 14,445,120 / 1,409,280 |
| New IRQ observe / activate calls | 55 / 219 |
| Continuous synthetic pair activations | 32: sixteen original syscall-path and sixteen added IRQ-path activations |
| Real privileged-provider calls / real task switches | 0 / 0 |

Independent review uses the actual host seed to compare the entire original
1,858-case prefix byte-for-byte. It also checks the 274 new IRQ export calls
directly from saved native results: twenty successful observations, seventeen
successful activations, 182 exact fail-closed activation changes and 55
prewrite refusals. Sixteen successful IRQ activations belong to continuous
pair histories; the remaining one is a valid flags-control activation. These
separate categories must not be collapsed into a hardware-switch count.

The original author check, native saved verifier and host saved verifier all
pass independently. Replay and review add zero compiler invocations, zero
native subject calls and zero guest executions. The original native build R1
stopped with a missing-file error before producing the admitted result; its
failure report remains separate from the successful R2 build.

## Reproduce

Run from the repository root with Python assertions enabled. The compiler
release directories must retain their original locks and complete qualified
artifacts. Compiler recovery is a separate prerequisite; these targets consume
explicit qualified Core and disjoint compiler paths. Every new native/host
output directory must be fresh.

```sh
make -f tools/tls_taskpair_transfer_pit_v3.mk tls-taskpair-transfer-pit-v3-all \
  TLS_PIT_V3_ROOT=build/tls-taskpair-transfer-pit-v3-fresh \
  TLS_PIT_V3_CORE_COMPILER=/absolute/path/to/core/native-compiler \
  TLS_PIT_V3_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler
```

The `all` target runs source/model guards, the two native compilations, the
ordinary host campaign and strict saved replay sequentially, including when
the caller supplies `make -j`. The independently callable targets are:

| Target | Work |
| --- | --- |
| `check-tls-taskpair-transfer-pit-v3-source` | Exact source/ABI derivation and preservation of the original model case prefix; no native calls. |
| `build-tls-taskpair-transfer-pit-v3-native` | Double compilation, original native admission and all nine standalone stack checks. |
| `test-tls-taskpair-transfer-pit-v3-host` | Actual ordinary native execution against the supplied native report. |
| `verify-tls-taskpair-transfer-pit-v3-saved` | Original strict native and complete saved host verifiers; no additional executions. |

For the retained original paths:

```sh
make -f tools/tls_taskpair_transfer_pit_v3.mk verify-tls-taskpair-transfer-pit-v3-saved \
  TLS_PIT_V3_NATIVE_REPORT=/tmp/heptakernel-tls-transfer-pit-v3-637657-r2/report.json \
  TLS_PIT_V3_HOST_REPORT=/tmp/heptakernel-tls-transfer-pit-v3-host-637657-r1/report.json
```

The archive preserves the original absolute report paths and frozen input
copies. A different source checkout or output location requires a fresh
build/campaign, rather than edits to those original records. Delivery Make
and documentation files have their own later source identities.

## Next integration boundary

A protected coordinator must connect the full IRQ capture and task scheduler
to this transfer protocol, execute the unchanged real TLS snapshot and FS/GS
restore providers, install the selected CR3, and admit the actual destination
witness before selected-frame return. It must preserve physical owner and
stack/frame lifetimes across that transition and satisfy whole-image stack
and mapping constraints. Same-task IRQs, nonzero TLS user continuations,
postwrite failures and refusal-to-return require their own actual guest
evidence. NMI, nested entry, SMP, migration, default syscall/exit integration
and physical reclamation remain separate requirements.
