# TLS task callback completion coordinator v4

> Integration correction: the original NONBLOCK end owner returns the bridge
> result on success, including 16 for exit cleanup. The zero-only NONBLOCK
> assumption described below belongs to historical V4 COMPLETE and is
> superseded by [COMPLETE v5](native-default-task-callback-complete-tls-v5.md).
> Its ordinary native and actual original-NONBLOCK boundary qualification
> preserves V4 RETURN, all original source/ABI files and this delivery's raw
> evidence. Actual full-bridge execution and default-runtime adoption remain
> separate acceptance work.

This additive ordinary HIA component connects successful syscall completion to
the retained task authority's cleanup, wake and selected-frame operations. It
also admits a normal return only for a runtime with one pending syscall. It
preserves the complete existing TLS PIT authority, wait, terminal, transfer and
callback-finish objects. It does not replace the full syscall bridge or select
a new default runtime.

The six-object native graph and its 4,941-call ordinary host campaign pass.
Every call compares all fifteen root allocations, their padding and guards.
The native source is also regenerated from a relocated frozen checkout with
identical source and ABI bytes. Actual full-bridge execution, physical task
root selection and privileged callback integration remain separate work; full
Linux acceptance remains `HOLD`.

## Two distinct results

| Export | Exact roots | Success result |
| --- | --- | --- |
| `native_default_task_callback_complete_tls_v4` | Read receipt 256; mutable authority 1,408; mutable parent status alias 4,096 bytes | Status zero. The caller then reads the authority phase; zero is neither a selected slot nor a frame pointer. |
| `native_default_task_callback_return_tls_v4` | Mutable authority 1,408; read transfer 3,584; mutable selected runtime 512 bytes | The original selected-frame gate's full frame address, after completing one pending syscall in the selected runtime. |

All root shapes are checked before payload reads. A shape refusal is full-width
`-22`. Other refusals are full-width results too. In particular, a nonzero
COMPLETE result such as `2` is a failure status and cannot be interpreted as
the authority's halt action. A successful COMPLETE followed by phase 2 means
the original parent cleanup reached the halted state. It produces no frame.

### Post-bridge receipt

| Offset | Bytes | Field |
| --- | ---: | --- |
| 0 | 8 | Little-endian `DTCBRC04` magic |
| 8 | 8 | Version 4 |
| 16 | 8 | Exact current authority capture serial |
| 24 | 8 | Exact interrupted slot, zero or one |
| 32 | 8 | Actual full-bridge `u32` result, zero-extended by the fixed wrapper |
| 40 | 8 | Full-width TLS completion result |
| 48 | 8 | Full-width NONBLOCK end result |
| 56 | 8 | Reserved zero |
| 64 | 160 | Complete post-bridge raw frame |
| 224 | 32 | Complete original process record |

The receipt must bind the current nonzero capture serial and interrupted slot,
and the authority must be in delegated phase 8 or cleanup phase 3. A stale
header or phase returns `-5`. After that binding, a nonzero TLS status is
propagated unchanged, followed by a nonzero NONBLOCK status. No authority or
status-page write has occurred at these refusals.

The original full bridge declares a `u32` result. COMPLETE refuses a receipt
above `UINT32_MAX` with `-71`; the fixed wrapper must zero-extend the actual
bridge result. This does not alter the old callback-dispatch owner's deliberate
low-32-bit classification. A delegated completion requires bridge status zero;
an exit cleanup requires bridge status 16. Other nonzero canonical bridge
statuses are returned as failures. Zero for an exit receipt is a protocol
refusal, `-71`.

For phase 8, the coordinator calls unchanged
`native_default_task_legacy_finish_tls_v2`. That provider requires all 152
non-RAX frame bytes to match the saved capture and publishes the full RAX
result. For phase 3, COMPLETE first requires all 160 receipt frame bytes to
match the saved interrupted frame, then calls unchanged
`native_default_task_cleanup_finish_tls_v2` with the original process32 and
bridge status 16. The original provider checks the exit syscall, low-byte exit
argument, process record and complete authority.

The exact exit-frame comparison matches the retained bridge: its terminal
exit route records the process and returns status 16 without publishing a new
raw-frame RAX. A successful child cleanup enters phase 4, so the coordinator
calls the original wake provider. An armed parent wait then consumes the
child's terminal record, copies four status bytes through the original parent
alias and selects the parent. An unarmed parent is selected while the child
remains a zombie until an ordinary subsequent wait consumes it. A successful
final parent cleanup leaves the original phase-2 halt action.

A successful COMPLETE cannot repeat after the authority settles. If original
cleanup or wake fails after mutating its owned state, the fixed caller must
fail-stop without retry, rollback or reuse. The host campaign includes a child
publication followed by a refused wake, and checks that a second COMPLETE and
a selected return are refused while retaining that partial state.

### One pending syscall per selected runtime

RETURN first invokes unchanged
`native_default_task_selected_frame_tls_v2`. A selected slot alone cannot
authorize a return: the original authority, stable phase, ACTIVE transfer,
selected transfer slot, configuration and serial relation must agree. The
coordinator then checks the gated address against the configured authority's
complete selected frame.

Before calling unchanged `native_disk_init_callback_finish`, it requires:

- Runtime phase at byte 16 equals 12.
- Observed callback count at byte 32 equals completed-return count at byte 40
  plus one, with the original unsigned 64-bit wrap convention.

The original callback-observe provider publishes precisely that pending
phase and increments the observed count. Original callback-finish publishes
phase 11, increments the completed count, copies the selected frame's full
RAX into runtime byte 112 and publishes its frame pointer at byte 200. The
other 480 runtime bytes remain unchanged. RETURN uses this original provider
without changing its body or publication order.

A second RETURN sees phase 11 and refuses `-5` before incrementing again.
Counter wrap from `UINT64_MAX` to zero is admitted when the observed count is
zero and phase is 12. Mismatched counts are refused. An initial task entry and
a PIT IRET have no newly pending syscall; their fixed wrapper must use the
existing selected-frame entry directly. They must not use this completion
export. A blocked parent's runtime stays pending while the child runs, then
finishes once when the parent is actually selected after wake and restoration.

These ordinary fields do not authenticate runtime identity. The fixed wrapper
must select the correct runtime512 root for the selected task. Passing some
other valid pending root cannot be detected from pointer-like scalar fields
alone. Exclusive, nonreentrant ownership and the original entry's physical
binding remain prerequisites.

## Complete native graph

The builder verifies and copies the four complete objects from the retained
TLS PIT authority report. It then compiles the unchanged callback-finish
source twice and the new coordinator source twice, with empty `PATH`; each
pair is byte-identical. The original admission gate admits all six objects,
35 ABI records and nine external calls in provider-before-caller order
`[2, 3, 4, 1, 0, 5]`. No shortened provider or host substitute is linked.

| New graph addition | Object SHA-256 |
| --- | --- |
| Complete original callback finish | `f272dd478eaf856f9ac1f1a0e0e08f0a7a4b2a6ecc5159598efeb92284d58985` |
| Callback coordinator v4 | `55c29d45584cfe8182cb9ce78f0071b95eb34b1079996acfea7bced7585bb033` |

The successful R2 build performs **four new subject-object compiler
invocations plus one admission-gate compiler invocation, five total**. Its
frozen `actual_new_compiler_executions=4` field counts the subject-object
invocations only. The preserved failed R1 had four subject-object compiler
invocations and stopped before admission on an incorrect builder expectation
for the existing u32/import ABI encoding. That expectation was corrected; no
subject source changed. Across both retained attempts the total is nine
compiler invocations. A saved replay performs none.

The complete linked text and metadata are bound to all six full objects, and
the whole text is checked for privileged or system-transition instructions
before host loading. Loaded bytes are compared again after the campaign.
All 26 exported paths satisfy the unchanged standalone stack policy:
COMPLETE requires 55,744 bytes, RETURN 49,840 bytes, and the maximum is
55,744 of 65,536 bytes. These standalone figures do not replace a combined
privileged-entry stack proof.

## Ordinary host qualification

| Observation | Count |
| --- | ---: |
| Actual native calls / complete saved records | 4,941 / 4,941 |
| Accepted / refused data controls | 2,699 / 2,242 |
| COMPLETE calls / RETURN calls | 2,373 / 2,412 |
| Accepted supplied completion receipts / pending returns | 515 / 2,060 |
| Closed-transfer return refusals | 93 |
| Calls in delegated histories / wait-exit histories | 48 / 218 |
| Calls retaining the same root allocations | 268 |
| Complete compared backing bytes / guard bytes | 78,818,832 / 9,486,720 |
| Compared roots per call | 15 |
| Native / host source inputs | 289 / 293 |
| Full bridge / actual FD cleanup / genuine callback-observe executions | 0 / 0 / 0 |
| Privileged providers / actual interrupts / actual task transfers | 0 / 0 / 0 |

The accepted counts include independent data mutations and are not counts of
actual task transfers or completed user syscalls. Callback observation bytes,
bridge receipts and privileged TLS provider results are supplied ordinary
fixtures. Actual native authority capture, dispatch, wait, terminal publish,
wake, transfer preparation/activation and completion code execute in the host.

Eight repeated delegated completions cover both slots and full-width syscall
results. Four continuous histories cover blocking and unarmed parent waits,
both exit syscall numbers, child initial entry, same-child PIT retention,
child getpid completion, cleanup/wake/reap and final parent halt. Byte-wise
receipt and runtime controls, every authority/transfer word, full-width error
precedence, malformed lengths, serial/slot binding, count wrap and duplicate
calls check complete buffers rather than a few output fields.

## Required integration and reproduction

The real wrapper must call the complete original
`native_disk_init_usercopy_frame` with all six machine argument words:
raw160, user4096 and the selected complete context122880. The process32 is at
context offset 79,280. Actual original FD cleanup, TLS completion and NONBLOCK
end must precede the receipt. A receipt alone cannot prove those calls ran.
The original callback-finish must not already have run before RETURN, and the
wrapper must bind the selected runtime, context, status alias and frame to
their actual protected allocations.

Run with assertions enabled from the repository root. The retained authority
report, compiler binaries and all original inputs must remain available. Use
fresh native and host output directories:

```sh
make -f tools/default_task_callback_tls_v4.mk default-task-callback-tls-v4-all \
  DT_CB_TLS_V4_AUTHORITY_REPORT=/absolute/path/to/tls-pit-native/report.json \
  DT_CB_TLS_V4_ROOT=build/default-task-callback-tls-v4-fresh
```

The aggregate orders source check, native build, host campaign and saved replay
even under `make -j`. `verify-default-task-callback-tls-v4-saved` invokes the
complete original native and host saved verifiers in a new isolated Python
process, with no additional subject calls:

```sh
make -f tools/default_task_callback_tls_v4.mk verify-default-task-callback-tls-v4-saved \
  DT_CB_TLS_V4_HOST_REPORT=/tmp/heptakernel-default-task-callback-tls-v4-host-637657-r1/report.json
```

The [validation directory](../validation/default-task-callback-tls-v4-20261222/README.md)
retains the complete failed R1, successful native R2, host R1, checks and
independent review, with original absolute report paths preserved. Reproducing
at another location requires a fresh run rather than rewriting those reports.
Physical dual-context layout, the complete real syscall bridge, actual cleanup
and default-runtime selection remain unqualified by this component.
