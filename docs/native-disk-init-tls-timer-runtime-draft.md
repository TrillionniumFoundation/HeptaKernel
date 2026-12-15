# Versioned TLS timer callback and publication draft

This is source for the next 103-object candidate. It has not been assembled,
linked, called or booted. The existing 102-object coordinator remains a
separate candidate with its original nonzero-user-GS timer blocker. The
default boot assembly, original timer, released compilers and budgets stay
unchanged.

## Two exact source edits

`tools/disk_init_tls_timer_binding.py` starts with the exact generated
102-object TLS callback source. It changes request word 8 at
`user_context_request + 64` to `native_disk_init_tls_irq_callback`, and
places the new adapter after the original four-byte fatal halt loop.
The original syscall callback fragment is unchanged.

The 25,062-byte prefix SHA-256 is
`5aefec33b57046afe0e1384d01e1b40c215b33f48b95a101f9b69a5bbac3b1a9`.
The authored 25,719-byte result SHA-256 is
`0ba6ef07620c3eb1834d2590d3ed5a950cf49b92326da3308b431229bcdc6333`.
The adapter source is 650 bytes; its required machine code is 21 bytes.

| Offset | Exact operation | Obligation |
| --- | --- | --- |
| 0 | `sub rsp,8` | Align the native call; preserve RDI/RSI |
| 4 | RIP-relative `lea rdx,system_context` | Third scalar is the actual protected context |
| 11 | Direct rel32 call to new timer | One additional native call |
| 16 | `add rsp,8` | Restore only the alignment word |
| 20 | `ret` | Return the full provider RAX |

The binder checks all labels, complete bytes, the 21-byte symbol extent,
both ELF symbol tables, the unchanged halt loop and unique RX load. The
adapter is an explicit global `STT_NOTYPE` assembly label (ELF info 16).
Every native `STT_FUNC` export after the halt loop remains attributed to
exactly one of the 103 original compiled objects. The adapter is proved
separately from its complete bytes; it is not a fabricated 104th object. User data,
a supplied PID or an external result scalar cannot supply context authority.

## Original HIA descriptor publication

The original `native_disk_init_user_context` reads request byte 64 and
publishes that full word to descriptor byte 16 after its original admission
and empty-context checks. The original context coordinator and complete
u64 success guard still precede GS setup. Assembly does not write the live
GS descriptor.

The versioned boot-publication binder preserves its original function
except for the one target substitution. The timer-start binder retains
every instruction, operand and status guard; only its callback receipt
name changes. Both copied bodies are compared against the pinned original
source. The original module is never edited or monkeypatched.

All ten request words are bound in both images. Only word 8 selects a new
target. The descriptor publisher, coordinator, GS installer, MSR setup,
IRQ terminal, timer startup and old zero-GS timer all remain complete
original objects. The added timer is one raw kernel object, with one export,
no imports, no relocations and no fabricated typed metadata.

The image initially contains an empty descriptor. The bound
`request[64] -> descriptor[16]` relation is a contract through the original
provider and success guard, not a live hardware observation. The latter
requires subsequent normal guest qualification.

## Physical roots and inventory

The context remains `0x401000` with 122,880 bytes. Its protected owner is
1,024 bytes at offset 119,200; its process record is 32 bytes at offset
79,280. The new timer reads both. Timer state retains its 256-byte parent.
The descriptor retains its 192-byte context parent. The IRQ raw frame is
exactly `[irq_top - 160, irq_top)`.

The physical binder reuses the full callback root proof and checks all
intervals against the four original stacks, parent roots, load permissions
and initial bytes. Containment or zero memory does not register a current
task or establish hardware GS authority.

`compose_native_binding` retains the exact 102-object prefix receipt and
adds the complete new timer text to both ELF inventories. Only the new
result reports 103 objects. Duplicate exports, paths, overlaps, fabricated
metadata and changed original text are rejected.

The nested prefix receipt is a source/object/text-custody record. It is not
passed to the old whole-inventory syscall checker: that checker correctly
rejects an image with an unlisted additional native export. The independent
103-object syscall proof first checks the complete actual symbol and object
inventory, then applies the original seven-object TLS call attribution to
the exact preserved 102-row prefix. Both actual images stay unchanged.

## Interrupt and stack obligations

The IRQ maximum is `max(168, 184 + C)`, where C is measured over the
actual new provider and every reachable private function in the final
image. The 184-byte debt is the 160-byte frame, the original eight-byte
indirect-call return, eight-byte adapter alignment and eight-byte new
direct-call return. The adapter adds 16 bytes at the original callback
boundary. The fixed policy remains `3 * maximum + 4096 <= 262144`.

Original boot 65,536-byte, fault 16,384-byte and syscall 262,144-byte
proofs remain mandatory. Sequential peaks combine by maximum. Neither
the original timer's bound nor a standalone component bound replaces
the actual image calculation.

The settled owner premise requires original successful FMASK setup
(`0x47700`, including IF and DF), exact capture/callback/final user return
and every reachable native callee. The complete graph must exclude an
IF-enabling instruction or premature privileged return. A staged syscall
owner cannot simply be assumed invisible. Actual hardware setup, IRQ
delivery and user return still need ordinary valid guest evidence.

NMI, nested interrupts/faults, migration, SMP, a kernel path that enables
interrupts mid-call, arbitrary user selector writes and user FSGSBASE are
outside this bounded contract. Cached task numbers, epochs and selectors
do not confer general Linux scheduling or task-registry authority.

## Checkpoint scope

This checkpoint supplies the exact source adapter, versioned publication
checks, full-object composition helper, physical-root contract, and the
new complete syscall/IRQ/IF static observers described below. Standalone
dual compilation is authored separately. These new observers have not been
executed. The full 103-object coordinator, all original regression gates
and normal CPL3 timer/SET_GS guests remain required. No new fault, invalid-memory,
protected-page or executed altered-code probe is introduced.
`runtime_qualified`, nonzero-GS runtime qualification and
`default158_qualified` remain false.

## Complete syscall and IRQ observers

`tools/check_disk_init_tls_owner_syscall_stack.py` retains the complete
original syscall proof body through eleven explicit source transformations,
recorded in its independent ABI. They change the actual inventory from
102 to 103, bind the extra raw object and new publication roots, prohibit
that IRQ-only object from entering any syscall path, include its input
receipt in before/after custody, and report the larger image accurately.
The original capture, three TLS calls, original bridge, observer, NONBLOCK
bracket, exit publisher, normal finisher, same-stack fail-stop and every
native function/debt/margin check are unchanged.

The observer reconstructs the adapted proof body from the pinned original
function and compares every byte against its own function. It calls the
original semantic TLS graph helper only after binding all 103 native
objects and passing the exact preserved 102-row subset. No original
function, policy, module, image or native export is monkeypatched.
The original `262144`, `224` and `3 * peak + 4096` values remain fixed.
The normal finisher still requires the original captured-frame reload into
RAX before the original stack restores and RET.

`tools/check_disk_init_tls_owner_irq_stack.py` requires that complete
103-object syscall proof, the full new publication/physical proof, and
every original raw object in both final ELF images. It measures C from
the actual new timer and all reachable private callees; the graph must
remain inside its one unchanged compiled object. It then uses the exact
6,441-byte original terminal stack-analysis function, without modifying
the original module. The new module explicitly resolves its sole
contractual indirect callback to the byte-bound adapter. The adapter
contributes 16 bytes at that callback boundary, yielding
`max(168, 184 + C)` on the same fixed IRQ stack.

## Conditional IF exclusion

The new IRQ observer re-analyzes every actual function in the complete
syscall proof with the original independent typed analyzer and all 103
native spans. It rejects an IF-restoring or enabling instruction, another
syscall/privilege transfer, a new stack handoff, or a newly reachable
timer. The callback, exit and fatal assembly interval is inspected too.

The complete original capture object is independently read and bound.
Its only privileged return must be its original final IRETQ, immediately
before the original terminal UD2; its only indirect call must be the
original callback transfer. The static proof retains the source-bound
FMASK value and the original setup success guard. It does not claim that
the setup actually ran or that no asynchronous event can occur.

Under the stated successful one-BSP setup and external exclusion
conditions, no maskable IRQ can observe the syscall owner's OPEN or
INFLIGHT phase; the normal return path requires the original settled
owner contract. NMI, further faults, migration, SMP, concurrent protected
root writes, arbitrary user selector changes and FSGSBASE remain excluded.
Neither this instruction scan nor a future normal guest run would itself
establish a general task registry, arbitrary Linux TLS behavior or
default syscall 158 acceptance.

## Source corrections retained in history

The earlier `ba093cce` checkpoint remains available. Source review found
that its global function-typed adapter would collide with the original
native-export inventory, and that a 102-row proof could not certify the
same image after adding a 103rd native export. This checkpoint uses the
explicit assembly-label kind and a complete independent 103-row proof.
No gate is weakened and no previous execution result is transferred:
both versions were source-only when these corrections were made.
