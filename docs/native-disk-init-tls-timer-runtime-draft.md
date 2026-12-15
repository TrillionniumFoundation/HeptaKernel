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
The authored 25,721-byte result SHA-256 is
`d0c486d15a6b97917de78cfe9367e7cc193991b335208fd359300f0a24b2a7b3`.
The adapter source is 652 bytes; its required machine code is 21 bytes.

| Offset | Exact operation | Obligation |
| --- | --- | --- |
| 0 | `sub rsp,8` | Align the native call; preserve RDI/RSI |
| 4 | RIP-relative `lea rdx,system_context` | Third scalar is the actual protected context |
| 11 | Direct rel32 call to new timer | One additional native call |
| 16 | `add rsp,8` | Restore only the alignment word |
| 20 | `ret` | Return the full provider RAX |

The binder checks all labels, complete bytes, function size, both ELF
symbol tables, the unchanged halt loop and unique RX load. User data,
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

`prefix_executable` explicitly observes those same final files with the
independently bound 102-object prefix inventory. No file or predecessor
report changes. Its result must remain labeled as a prefix subgraph proof;
the final coordinator must also bind all 103 and prove the IRQ-only addition.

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
checks, full-object composition helper and physical-root contract.
Standalone dual compilation is authored separately. The full 103-object
coordinator, new IRQ/IF graph proof, original regression matrix and normal
CPL3 timer/SET_GS guests remain required. No new fault, invalid-memory,
protected-page or executed altered-code probe is introduced.
`runtime_qualified`, nonzero-GS runtime qualification and
`default158_qualified` remain false.
