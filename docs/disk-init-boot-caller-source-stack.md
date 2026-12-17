# Conditional stack debt at the frozen boot call sites

The frozen boot source contributes **zero bytes of outer caller stack debt**
at `anon_init_call_site` and `user_context_call_site`, conditional on every
preceding native call returning with its established stack contract. The
source resets RSP to `boot_top` and does not change it again on the normal
boot flow. This observation makes the existing candidate `anon_start` bound
fit the source's 65,536-byte boot-stack reservation under the unchanged
`3 × peak + 4,096` policy.

The resulting **3,936-byte policy margin permits 1,312 additional raw caller
bytes**, because the policy multiplies those bytes by three. It does not
permit an additional 3,936-byte caller frame.

These are conditional source and retained-component comparisons. No new
assembly object, bootable ET_EXEC, runtime activation, native entry or guest
was produced. The candidate 93-object analysis image does not contain the
outer boot assembly. Its complete object binding therefore cannot establish
the new outer CALL displacements, final stack addresses, GS descriptor,
interrupt tables or architectural return path.

## Fixed evidence

| Evidence | Exact Git blob identity | Role |
| --- | --- | --- |
| `arch/x86_64/disk_init_boot.S` | `1d47d0f3d0ad61a241a55cf111b840a7236d21a5` | Original 22,101-byte assembly source |
| Original boot-stack policy | `69d99ca24efd3b8eae23675a713657bfe5342869` | Unchanged threefold multiplier, 4,096-byte reserve and entry limitations |
| 93-object graph receipt | `c140d5e6b928fa726736ddadf205995e23432ba4` | Object roles and absence of an assembly object |
| 93-object component-stack report | `ab6bac2a7a89a1aa52b5d5bfac596d312bc9be7f` | Existing `anon_start` and stable usercopy-frame bounds |
| Owner-start component-stack replay | `7374857e3a63629b062b7ebcda5b4b9d1ddbc07f` | Existing original context-start provider bound |
| Original callback-observer ABI | `3bdfb0cced9e5ea0268ae9d312409208fda64da8` | Explicit requirement to derive actual callback RSP |
| Original user-context ABI | `2c000c03318e167ca5d43b0ce44298250f16b912` | Descriptor callback/top fields and caller provenance obligations |
| Original context-start ABI | `2ab0485d96776538045a60bfb50c7d5ddfcc9502` | Existing 80/1,280-byte root shape |

The raw 93-object report and its 36,945,157-byte decoded transcript are
already preserved in the earlier component-stack archive. Their identities
are read and checked here; they are not reconstructed or relabeled as a new
whole-runtime result. The new observer rereads all nine fixed inputs plus
its own source bytes before saving its report, then reads back the complete
saved JSON bytes.

## Boot stack: all 20 source call sites

The 32-bit source sets ESP to `boot_top`. The `long64` label independently
sets RSP to `boot_top` at source line 80. The normal flow from there through
`boot_flow_end` has twenty native calls and no push, pop, manual allocation
or other RSP write. The `PHASE` macro expands to one stack-neutral memory
store. Capturing RSP into the runtime receipt is also a read of RSP.

The report records all twenty targets in source order: descriptor tables,
IDT activation, TSS activation, memory admission, memory start, paging start,
CR3 reload, PIC masking, VFS snapshot, ext2 import, exec start, page start,
loader-alias retirement, anonymous start, stack start, context start, GS
setup, SYSCALL setup, timer start and user entry. Each source CALL has zero
outer debt relative to `boot_top`, provided all earlier returning callees
preserve RSP. Native frames from sequential completed calls do not accumulate.

`native_enter_user` is a separate terminal handoff on success. Its admitted
machine code switches to a user frame; that successful path is not modeled
as an ordinary return to the boot stack. The assembly's unexpected-return
path goes to `fatal_status` and retains its separate failure condition.

| Actual source call | Stack | Debt before CALL | Existing callee bound, excluding incoming CALL | Conditional peak, including CALL | Original policy requirement | Source reservation |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `anon_init_call_site` → `native_disk_init_anon_start` | Boot | 0 | 19,160 | 19,168 | 61,600 | 65,536 |
| `user_context_call_site` → `native_disk_init_context_start` | Boot | 0 | 6,616 | 6,624 | 23,968 | 65,536 |
| `bridge_call_site` → stable `native_disk_init_usercopy_frame` | Syscall, under the original capture admission | 224 | 56,760 | 56,992 | 175,072 | 262,144 |

For anonymous start, the permitted additional caller debt C satisfies
`3 × (19,168 + C) + 4,096 ≤ 65,536`, hence `C ≤ 1,312`.

The context-start bound comes from the same original provider object
`6746820562719529ab8335b80861421a2d3c2f0a`, retained as object 83 in the
93-object candidate and as `context.o` in the owner-start analysis. This
audit checks that equality before using its 6,616-byte transitive bound.
It does not substitute the new owner-start export for the assembly's actual
context-start call.

The frozen boot source contains no seed, owner-start, owner-guard or
callback-finish call. In particular, the candidate v2 initializer's valid
seed/ownership prerequisites are not established by these stack numbers.
The existing context call supplies two roots, 80 and 1,280 bytes; a future
owner-start installation also needs a real, separately bound owner root.
No owner authority follows from an available stack budget.

## Syscall callback: 56 local bytes, 224 bytes under capture admission

The assembly callback pushes RBX, RBP and R12–R15, then subtracts eight
alignment bytes. Its local frame is therefore 56 bytes. Both the callback
observer and stable usercopy-frame call occur before that frame is restored.
The bridge's six argument words use registers and do not add a stack argument.

The existing raw capture object has identity
`b9b09ff1a47049083c37033823483fac3f38c83f`. Its export starts at text offset
24; the preceding generic compiler prefix is not the SYSCALL entry.
The retained disassembly's complete 640-byte text is checked against the
original and linked text identity
`5ccd20047d3c89f6aebe4b24fd05a7d12a670b4a`.

From the exported entry, the recorded prefix switches GS and exchanges RSP
with descriptor word 8, pushes twenty words (160 bytes), performs a balanced
PUSHF/POP pair, and aligns RSP down to 16 before the indirect callback CALL.
Under the admitted 16-aligned `syscall_top`, the alignment consumes no
additional bytes. The transient flags read reaches 168 bytes; the callback
CALL likewise places its return word at depth 168. The assembly's 56 bytes
then put the bridge call site at depth 224:

`160 capture bytes + 8 capture CALL bytes + 56 callback bytes = 224`.

This uses the original live-GS/stack/callback contract as a condition. Reading
the fixed bytes does not prove that the new runtime descriptor actually
names this callback or this stack, that the high-alias entry was installed,
that all capture guards pass, or that reentry cannot occur. The original
Analyzer still rejects that indirect CALL if asked to analyze it. This audit
does not add an indirect-call rule, rerun the Analyzer over it or qualify
architectural return.

The normal assembly callback restores its eight alignment bytes, pops the
six registers in reverse order, and returns. Its bridge decision compares
the low 32 bits in EAX: status 16 selects terminal exit and another nonzero
status selects fail-stop. This source audit preserves that width.
`process_exit` inherits the same 224-byte conditioned debt, calls the existing
exit publisher, and enters a CLI/HLT loop. It does not restore the callback
frame and resume user execution. No callback91 completion layer is present.

## Fault and fail-stop paths

The fault calculation remains conditional on the existing descriptor/IST
entry contract. A 40-byte hardware frame plus the normalized error/vector
pair gives 56 bytes at `fatal_trap`. Its fifteen general-register pushes add
120, reaching 176. Four temporary control-register words add 32, so the
fault-publication CALL has 208 bytes of caller debt. Its return removes those
32 bytes before reaching `fatal_status`. This audit does not reprove the
hardware frame, descriptor activation or nested-fault behavior.

`fatal_status` has multiple incoming stack owners. It pushes R12 and aligns
RSP down to 16. For incoming debt D below a 16-aligned stack top, its caller
debt before `native_disk_init_stop_report` is `16 × ceil((D + 8) / 16)`.

| Incoming edge | Conditioned incoming debt | Debt before stop-report CALL |
| --- | ---: | ---: |
| Boot failure after a balanced native return | 0 | 16 |
| Syscall callback failure under capture admission | 224 | 240 |
| Fault path after temporary-word restoration under IST admission | 176 | 192 |

The stop-report callee's transitive bound is not recomputed here. These rows
must not be read as complete fault-stack or failure-path qualification.
The original policy explicitly excludes early pre-IDT/TR exception recovery,
nested faults, NMI, SMI, machine checks and broader concurrent entry.

## IRQ ownership and remaining machine-code binding

The source descriptor request supplies distinct fault and IRQ stack ranges.
Trap-table vector 32 selects `native_disk_init_irq_user`; the user-context
request names `native_disk_init_timer_irq` and `irq_state`. The source reserves
262,144 bytes for IRQ, but the native gate owns its actual entry saves and
stack switch. There is no IRQ assembly entry-save sequence in this file
from which to derive its caller debt. Neither the syscall callback's 224
bytes nor the fault path's 176 bytes is an IRQ bound.

The next exact-image obligations are concrete:

- Bind the assembled `anon_init_call_site` CALL to the candidate anonymous
  start closure and its actual final stack symbols, after establishing the
  v2 seed and provider prerequisites.
- Bind the assembled `bridge_call_site` to the candidate stable usercopy-frame
  closure, and independently preserve the live capture/descriptor/high-alias
  and return contracts.
- Rebind the actual context-start CALL and stack symbols in that final image;
  an owner-start replacement needs its own real producer/root integration.
- Include every boot closure and reachable failure edge in the unchanged
  exact-image boot policy, and separately satisfy fault, syscall and IRQ
  entry obligations.

The current result closes the source-level outer-debt question for these
actual call sites. It leaves all whole-runtime, physical-effects, owner
authority, architectural-return and full-Linux qualification flags false.

## Execution accounting

The new observer performs only Python parsing, hashing, fixed-byte readback
and integer arithmetic. It imports no project module. New assembler,
compiler, linker, objdump, native prelink, library, HIA source-interpreter,
provider, subject and guest counts are all zero. The original component
reports and retained disassembly are consumed unchanged.
