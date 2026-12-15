# Bounded CPL3 task authority and normal terminal wait

**Status: authored source candidate; native compilation, ordinary execution,
whole-image binding, stack measurement and guest execution are pending.**
This layer is being built against main `2ae686c3`. It does not change the
default disk runtime, the released terminal/wait owner, any compiler lock,
or any prior fixture.

## The concrete runtime boundary

The existing `guest_pit_cpl3_start64`, `guest_pit_cpl3_irq64`,
`pit_cpl3_restore64` and `pit_cpl3_switch_root64` already provide a real
two-context CPL3 interrupt/IRET path. Their five-byte deadline request is
not a process registry. The A/B tags are user GPR/stack canaries. The
optional FD fixture's 101/202 values are file object handles, not PIDs.
Its private SYSCALL entry only implements a bounded read path. The default
disk runtime's `process_exit` instead halts its sole process; it does not
publish an event for either PIT context.

The new owner is an ordinary HIA implementation of the protected pair
registry and real saved-frame transfer decisions. It has no externally
supplied `already_terminated` boolean. The ordinary source cannot itself
read CR3, TR, TSS or CPL; the independent image/entry binder must connect
each invocation to those real observations. Until that connection executes,
the source is not evidence of task creation or termination.

Two independent single-thread leaders are provisioned at boot. PID and
incarnation come from kernel-owned fixed configuration, are copied into
the protected registry, and are bound to the two admitted initial frames,
CR3 roots and user stacks. The first implementation has no allocation,
fork, PID/slot reuse, general thread groups or resource reclamation.
The entire resource footprint remains allocated after child exit and reap.
The fixture has no FD/OFD resources; it does not bypass cleanup of a live
default-runtime file graph.

## Public interfaces and layout

| Export | Roots | Return |
|---|---|---|
| `native_task_pair_init` | config read128, initial frames read320, authority mut1280 | action0 or negative component error |
| `native_task_pair_pit_capture` | actual frame read160, authority mut1280 | selected slot0/1 or negative component error |
| `native_task_pair_syscall` | actual frame read160, authority mut1280, mapped parent page mut4096 | selected slot0/1, final stop2, or negative component error |

All sizes are exact and checked before payload access. The 1280-byte
authority contains header64, config128, two records64, two complete
frames160, the unchanged ledger128, raw request64, raw workspace352,
terminal request64 and provider reply32. The JSON ABI gives every offset.
Initialization requires an entirely zero authority allocation, validates
both initial frames and publishes its magic last. No concurrent atomic
initialization is claimed.

The selected record is the only RUNNING record. The ready bitmap includes
RUNNING/RUNNABLE and excludes WAITING, EXITING, ZOMBIE and REAPED. A dispatch
epoch is a separate full-width nonwrapping counter; neither it nor the
old ledger epoch substitutes for a task incarnation. The one-child ledger
starts at epoch1, publishes at2 and consumes at3. The dispatch owner does
not expose a slot-reuse operation.

The frame layout is the real PIT order: R15,R14,R13,R12,R11,R10,R9,R8,
RDI,RSI,RBP,RBX,RDX,RCX,RAX,RIP,CS,RFLAGS,RSP,SS. In particular RCX is
offset104 and RDX is96. This differs from the default disk frame adapter.
This fixture uses CS0x33/SS0x3b; the default adapter requires CS0x43/SS0x3b.
An equal160-byte length does not make those ABIs interchangeable.

## Original owners remain responsible for wait semantics

The new caller imports the complete original `native_task_wait4_plan`,
`native_task_normal_terminal_publish` and `native_task_wait_consume`.
The original two objects and all five of their exports remain present,
with complete text and original ABI records. The intended ordinary graph
is three objects, twelve records and four external relocations, admitted
by the unchanged capacity24 gate. Those counts are authored expectations
until native build/readback confirms them. Privileged boot objects remain
outside that ordinary graph and require their own unchanged custody proof.

PID/options enter the original raw planner unmodified from the captured
parent syscall frame. The HIA owner therefore retains the already
implemented Linux low32 conversion and illegal-options/INT_MIN ordering;
no Python projection is used as production behavior. Current PID,
parent linkage, incarnation and ledger epoch come from protected state.
The provider is called before bounded status/rusage scope checks. A
failed scope check never consumes its otherwise prepared event.

The new public return is a **transfer action**, not syscall RAX. Ordinary
wait errors are placed in the parent's saved RAX and return action0.
Every value above2 must take the kernel stop path. Original documented
negative provider statuses retain all64 bits; an unexpected nonnegative
provider failure maps to -5 so it cannot be mistaken for action1/2.

## Blocking, exit, wake and consumption

PENDING stores the actual parent continuation, marks the parent WAITING,
removes its ready bit and selects a RUNNABLE child. It never returns a
completed wait result to CPL3. The saved full raw request and status
location remain protected while the child runs.

An admitted child syscall60/231 first makes the child nonreturnable
EXITING and removes its ready bit. It then calls the original terminal
publisher using the authenticated current record, the real raw exit code
and current ledger epoch. On success the child is a retained zombie.
If the parent is WAITING, the owner reconstructs the original raw request
from its actual saved frame with the new ledger epoch, invokes the old
planner and consume owner, writes the parent's return result and bounded
status, clears the wait arm and selects the parent. If the event arrives
earlier, it remains WAITABLE until the parent's later syscall consumes it.
No entry path can requeue or select the departed child.

Processing runs on one BSP with hardware interrupts masked from entry
through final root/frame selection. This covers the two event-before-wait
and wait-before-event serializations; it is not an SMP wait queue or an
idle-CPU wakeup implementation. After a valid capture has been parked,
an internal/provider refusal may leave diagnostic scratch or EXITING
state. The transport stops rather than restoring the departing child.
Only the early shape, stable-state and frame admission refusals promise
no payload writes.

For this bounded syscall61 path, rusage must be NULL and status is NULL
or the exact admitted address0x600100. HIA writes exactly four bytes at
offset256 in the supplied parent page only after the original consuming
reply indicates a status. NOEVENT and ECHILD preserve the page. This is
an actual fixed mapped-page store once the guest runs, not general
faultable usercopy, and no rollback after event consumption is promised.

The parent may perform its final normal exit only after the child is
reaped. The final stop action retains both resource allocations and all
diagnostic state. Early parent exit is outside this bounded scope; no
reparenting behavior is invented.

## Physical and architectural proof obligations

The binder must prove kernel-private ownership of the registry and both
frame banks, their exclusion from every user mapping and all four active
stack ranges, and the actual source160-byte entry extent. Actual CR3,
TSS.RSP0, TR/descriptor and entry RSP must agree with the protected current
record. SYSCALL must switch stacks before any push/call or user-RSP
dereference. The CPU interrupt gate and programmed FMASK must keep the
entire handoff region nonreentrant.

Under the child root, virtual0x600000 names the child's private backing.
It cannot be passed as the parent's status page. The isolated guest will
provide a dedicated supervisor-only RW/NX alias to the parent's actual
physical data page in **both** roots, with a complete mapping/readback
proof. That alias must exclude authority, frames, all stacks and code.
The privileged transport must admit the chosen saved frame through the
unchanged native IRET policy, install its exact root, read CR3 back, then
restore all GPRs and IRETQ. Its target index comes only from HIA's action,
never the old tick byte, a user marker or a file-object handle.

The old APIC handoff is not substituted: it requires ISR0x51 and two
actual16376-byte stack windows, which do not describe PIC IRQ0 and these
BSS saved frames. The new complete image must be measured against the
unchanged budgets: boot65536, fault16384, syscall262144 and IRQ262144,
with three times the actual complete path bound plus4096. No standalone
component bound, old APIC assumption or predecessor report substitutes
for those image measurements.

## Normal guest evidence to be implemented

The first timeline has A receive WNOHANG0, a real PIT switch A→B, a normal
B sched_yield transfer to A, a blocking parent wait transfer to B, then
B's normal exit and A's actual wait continuation. The second timeline
lets B exit after the PIT switch before A calls its blocking wait. Both
are to run on PC and Q35, using the real HIA caller and unchanged two
provider objects.

The guest checks child PID, `(exit_code &255)<<8`, unchanged status for
NOEVENT and repeated ECHILD, actual saved continuations and full canaries.
Code after the child's exit is a normal store to its own allocated page;
its sentinel must remain unchanged. It is not an invalid instruction or
fault probe. A normal parent exit produces the kernel receipt and halts.
No UD2 is used as a successful completion, and no new invalid-pointer,
protected-page or modified-machine-code execution is part of this task.

A successful ordinary host campaign will only qualify byte/state
semantics. A successful future guest must separately prove the actual
normal exit/no-return and parent-resume path. Neither will claim fork,
general resource teardown or default-runtime wait4 support.
