# Real wait4 blocking and retained-current TLS PIT return

The fixed wait/retain guest passes its complete **PC and Q35 matrix**. Eight
positive boots execute **68 retained-current task returns through 76 actual
hardware PIT IRQs**, after the parent blocks through a real native `wait4`.
The child remains selected. Four separate deliberately defective boots each
stop at their first IRQ with the expected full-width return-gate refusal.
Saved verification rereads all twelve executions and 341 frozen source inputs
with zero new guest executions.

This extends the [qualified V3 TLS preemption guest](native-tls-taskpair-pit-v3-guest-20261222.md)
with the other scheduling decision: a blocked peer must stay blocked while
the currently running task continues. The new fixture and observer are
additive. The ordinary HIA authority, transfer and TLS owner bodies, all 21
native subject objects and the earlier V3 guest remain unchanged. Default
runtime connection remains false and whole-Linux acceptance remains **HOLD**.
The [complete evidence package](../validation/tls-taskpair-pit-wait-v4-guest-20261222/README.md)
retains the actual records, producer inputs and independent readback.

## A real blocking wait

The warmup still executes sixteen actual CPL3 SYSCALL captures. The parent's
eighth operation, global row 14, now invokes syscall number 61 with:

| Register | Actual wait4 argument |
| --- | --- |
| RDI | `-1`, encoded as `0xffffffffffffffff`: wait for the retained child |
| RSI | `0x40004100`, the permitted user status address |
| RDX | Zero options: a blocking wait |
| R10 | Zero rusage pointer: NULL |

The stimulus explicitly sets RDX and R10 only for wait4 and restores user
RFLAGS to 514 before every SYSCALL. The observer checks the complete original
160-byte raw frame, including these register positions. The unchanged native
authority delegates to its original wait provider, obtains the live-child
blocking disposition and changes parent state from RUNNING (1) to BLOCKED (3).
It arms the pending continuation with the actual status address and selects
the RUNNABLE child. No assembly or ordinary fixture writes a BLOCKED task
state into the authority.

The warmup has **six cooperative yields and one blocking-wait root switch**.
Its version-4 header retains a count of seven total warmup root switches.
Eight SET operations establish nonzero FS/GS owners, and the original typed
restore/CR3/activation sequence executes seven times during warmup. The final
child syscall remains native getpid39 returning task ID 22.

At the first IRQ, authority serial is 17, selected slot is one, parent state
is BLOCKED and child state is RUNNING. The parent's saved frame contains its
original pending wait4 operation. The child has eight completed user results;
the parent has seven. The parent status destination retains its previous
value because this campaign never completes or reaps the child. The parent's
IRQ probe remains entirely zero throughout.

## Retain-current interrupt path

Every positive nonterminal IRQ collects actual hardware112 and captures the
current 160-byte user frame through the original TLS-aware HIA PIT authority.
The authority capture increments its serial and enters the captured phase.
The fixture confirms the other task is BLOCKED, then calls the original HIA
scheduler. Scheduling selects the same child and resolves the captured phase
back to that active slot.

The original selected-frame gate requires matching ACTIVE transfer state and
returns `authority + 480`, the child's retained frame. The native interrupt
terminal returns that exact frame. The observer requires all 160 selected
bytes to equal the current interrupted frame, so every GPR, RIP, flags and
unaligned RSP is preserved.

During these IRQs, the transfer state remains byte-for-byte unchanged at
ACTIVE, transfer serial 8, current/target slot one and last transfer capture
serial 16. There is no IRQ transfer observation, TLS restore, activation or
CR3-switch call. The task owners keep their complete 1,280-byte contents,
incarnations, ownership epochs and TLS generations. The parent's complete
160-byte blocked frame also remains unchanged in every before/after root
allocation. Actual IRQ CPU snapshots always identify the child's CR3 and
nonzero FS/GS bases.

As in V3, an extra terminal IRQ observes the final user continuation and
publishes the result. It performs no additional authority capture or schedule
operation. The native PIC acknowledgement still changes the observed IRQ0
in-service state from one to zero on every event.

This ordering distinguishes a retained current task from a pending cross-task
transfer. Calling transfer observation when the peer cannot run would leave
CAPTURED transfer state and make return unsafe. The positive retained path
preserves ACTIVE transfer state and resolves only the authority's captured
phase.

## Independent observation and controls

The observer retains V3's complete hardware, page-table, private-page, frame,
root/guard and CPU-trace checks. Each 32,768-byte row is reconstructed in full,
including unused hardware slots, unused restore/activation regions and all
padding. Every warmup transition is independently replayed, including the
actual wait4 provider operation. The expected authority becomes BLOCKED through
that operation, rather than by changing the observer's initial state.

The complete CPU traces require external vector 32, CPL3, the exact fifteen
live GPRs, RSP, RIP, RFLAGS, CR0/CR3/CR4, EFER, FS/GS bases and selectors, TR,
GDT and IDT. Saved IRQ RF and PUSHFQ RF/VM behavior remain exact. Both user-data
pages, both user stacks, all four private TLS pages and all 5,120 page-table
entries are compared. Protected roots/config and the other task's private
pages remain inaccessible through user mappings.

Two deliberate defects each execute on both boards:

| Control | Actual failure state | Return result |
| --- | --- | --- |
| Skip PIT scheduling after capture | Authority stays in captured phase 6; transfer remains ACTIVE. | Selected-frame gate returns full-u64 `-11`. |
| Start transfer observation despite the BLOCKED peer | Authority schedules the child, but transfer is left CAPTURED at phase 2. | Selected-frame gate returns full-u64 `-11`. |

Both controls stop before any user return. The observer checks the complete
partial state and all unused zero rows, then requires the unchanged positive
semantics to reject the capture. The four control IRQs contribute no retained
return or task-transfer credit.

Independent readback additionally inspects each actual wait frame's four
arguments, the RUNNING-to-BLOCKED transition, live-child wait disposition,
pending status address, blocked frame lifetime and immutable transfer/owner
bytes. Every native object is reconstructed in both ELF forms, applying only
its declared rel32 calls. The additive producer checker requires exact typed
role order and raw-terminal selection from the five qualified reports while
retaining the original saved verifier.

## Actual campaign

Each positive case runs once on PC and once on Q35:

| Case | Requested returns per boot | User flags | Boots | Retained-current returns | Hardware IRQs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Retain | 2 | `0x202` | 2 | 4 | 6 |
| Repeated | 16 | `0x202` | 2 | 32 | 34 |
| Direction flags | 8 | `0x602` | 2 | 16 | 18 |
| Arithmetic flags | 8 | `0xad7` | 2 | 16 | 18 |
| **Positive total** | | | **8** | **68** | **76** |

The eight positive boots include eight actual blocking waits, 128 warmup
SYSCALL captures, 120 completed user syscall observations, 64 applied SETs and
56 warmup root switches. Positive IRQs perform 68 native captures, 68 schedules,
76 collector calls, 76 selected-frame gate calls and 76 PIC acknowledgements.
IRQ task transfers, IRQ transfer observations, IRQ TLS restores, IRQ activations
and IRQ CR3 switches are all zero. The four controls execute four further IRQs
with zero positive return credit. One successful first-PC preflight is retained
as diagnostic history outside the formal matrix totals.

All six images bind the same **21 complete native objects and 336,446 subject
text bytes**. The typed graph remains eleven objects, 57 ABI records and 21
calls. Six ordinary admission-gate compilations/evaluations accompany the six
image builds; the guest runner compiles no replacement subject object. Each
image has ELF64 and ELF32 forms with identical allocated/loadable bytes.

The original fixed stack budgets remain intact:

| Entry | Measured maximum | Required with `3 * maximum + 4096` | Capacity |
| --- | ---: | ---: | ---: |
| Boot | 8,928 | 30,880 | 65,536 |
| SYSCALL | 16,816 | 54,544 | 262,144 |
| IRQ | 13,520 | 44,656 | 262,144 |

The fault stack remains 16,384 bytes. This campaign does not execute or qualify
fault recovery, nested interrupt/NMI, SMP, migration or FP/SIMD state transfer.

## Deterministic derivation and reproduction

`tools/author_tls_taskpair_pit_wait_v4_guest.py` checks exact SHA-256 pins for
both V3 fixture files, performs one-use substitutions, and reproduces both V4
files exactly. Its changes introduce the real wait stimulus, observe/restore
warmup routing for syscall61, a same-task IRQ scheduling path and the two
explicit controls. It verifies that the IRQ include contains no restore,
CR3-switch or activation call. All original ordinary HIA bodies and object
identities remain unchanged.

The five qualified producer reports are the same categories as V3: original
TLS default authority graph, original five architectural terminals, additive
TLS PIT authority, additive IRQ transfer, and the zero-TLS PIT guest supplying
IRQ/PIC/PIT terminals. Follow
[the V3 prerequisite procedure](native-tls-taskpair-pit-v3-guest-20261222.md#reproduction-from-qualified-prerequisites)
to recover/build them under their unchanged compiler locks. The QEMU binary
and fixed TCG/CPU/memory/icount arguments are identical to that procedure.

From the repository root, use a fresh output directory and explicit inputs:

```sh
make -f tools/tls_taskpair_pit_wait_v4_guest.mk tls-taskpair-pit-wait-v4-guest-all \
  TLS_PIT_WAIT_GUEST_NATIVE_REPORT=/absolute/qualified/tls-authority/report.json \
  TLS_PIT_WAIT_GUEST_TRANSPORT_REPORT=/absolute/qualified/tls-transport/report.json \
  TLS_PIT_WAIT_GUEST_AUTHORITY_REPORT=/absolute/qualified/tls-pit-authority/report.json \
  TLS_PIT_WAIT_GUEST_TRANSFER_REPORT=/absolute/qualified/tls-pit-transfer/report.json \
  TLS_PIT_WAIT_GUEST_ZERO_TLS_REPORT=/absolute/qualified/default-task-pit-guest/report.json \
  TLS_PIT_WAIT_GUEST_QEMU=/absolute/qualified/run-qemu \
  TLS_PIT_WAIT_GUEST_QEMU_BINARY=/absolute/qualified/qemu-system-x86_64 \
  TLS_PIT_WAIT_GUEST_OUTPUT=/absolute/new/tls-taskpair-pit-wait-v4-guest
```

The Make target runs deterministic author checks, all six cases on both boards,
and the combined original-plus-producer saved gate in order, including under
`make -j`. It forwards no case or board subset flags. The saved target requires
no new guest execution:

```sh
make -f tools/tls_taskpair_pit_wait_v4_guest.mk verify-tls-taskpair-pit-wait-v4-guest-saved \
  TLS_PIT_WAIT_GUEST_REPORT=/absolute/completed/tls-taskpair-pit-wait-v4-guest/report.json \
  TLS_PIT_WAIT_GUEST_BINDING_RECEIPT=/absolute/new/tls-pit-wait-producer-binding.json
```

The additive checker calls the unchanged V4 verifier once, requires the full
twelve-execution matrix, and compares all 126 object selections with qualified
producer reports. Its receipt stays separate from the frozen guest report.
Original absolute paths/hashes are provenance and are never rewritten merely
to make archive replay pass.

## Remaining lifecycle and default-runtime work

This campaign proves that a real pending parent wait remains blocked through
repeated timer interrupts while the live child resumes with its TLS intact.
It does not execute child exit, final wait status publication, wake, reap or
physical resource reclamation. Those transitions must preserve the same task
and owner authority while connecting actual cleanup and continuation return.

The fixed loader-owned roots also do not provide general default task leases.
Default workspace activation, selected-frame lifetime, complete syscall
dispatch and the combined default image's acceptance matrix remain separate
integration steps. No default image, original source report or earlier guest
qualification is replaced by this publication.
