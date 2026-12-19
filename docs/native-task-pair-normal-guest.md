# Isolated normal task-pair guest candidate

This candidate connects the compiled task-pair authority to two fixed CPL3
continuations. It is separate from the default disk runtime and does not claim
that default exit or wait4, fork, task allocation, resource reclamation, general
user copyout, TLS switching, SMP, or arbitrary user stacks are implemented.
Source construction and image linking do not execute those continuations.

The complete original raw wait4 and terminal/wait objects remain in the exact
ordinary three-object graph: 3 objects, 12 ABI records, 4 external relocations,
and unchanged capacity 24. The additional 16 existing Core v8 bootstrap owners
are separately source/compiler/object/whole-text bound. They are not silently
admitted as an expanded ordinary graph. Both final ELF encodings must retain
the exact ordered 3936-byte ordinary metadata and every native text byte, with
only the four declared ordinary CALL relocations resolved by the linker.

## Construction and immutable predecessors

The builder reads the unchanged bootstrap, linker, boot cases, and original
PIT root helpers pinned in the new ABI. It creates a private bootstrap copy,
replaces its PIT include with the new transport, and gives its `.incbin` the
private packed case path. The frozen root-helper substring is inserted whole.
No existing source, Make target, runtime workflow, compiler, lock, provider,
or default syscall router is edited.

The generated copy has three explicit allocation-to-alias replacements. The
old bootstrap stack and guard labels refer to the new 65536-byte boot stack
and its adjacent guard. The original IST and emergency labels both refer to
the new 16384-byte nonreturning fault stack. This makes the early bootstrap
use the same declared budgets rather than silently relying on its older
262144-byte stack or 8192-byte IST. The old fault and emergency aliases are
not independent reservations, and nested/reentrant faults are outside this
single-BSP fail-stop contract. IRQ and syscall each have a separate 262144-byte
reservation. The later syscall/IRQ transport must be proved against those
actual linked symbols; no old APIC task-stack window is reused.

The native-report consumer first compares every original producer source with
the same byte-identical source in this tree. It then invokes the unchanged
original verifier in that producer's source tree, preserving its absolute
paths and all of its strict equality checks. The three admitted ordinary
objects are copied intact; this image builder does not recompile or call
them. Core bootstrap sources are independently compiled twice with the pinned
Core compiler and an empty PATH. Renaming may change only the one public name
and an empty relocation section's representation; the complete text, all
other sections, symbol properties, and absence of imports remain checked.

## Real transport required for lifecycle credit

The parent and child have distinct CR3 roots, fixed user stacks, fixed PID and
incarnation values, and protected authority records. User tags are only
canaries. Neither a user-supplied scalar nor a nonzero completion field proves
current task identity. At each syscall and PIT entry, the transport checks
the real CR3, exact current stack position, live TSS RSP0 and IST1, STR/GDTR,
complete busy-TSS descriptor, and the authority-selected root. FS/GS bases and
FSGSBASE are excluded by actual reads. Interrupts and tracing stay inside the
single-BSP IF-cleared interval. All 15 GPRs are saved before any checks.

The syscall transport switches to its dedicated kernel stack before touching
the user RSP. It forms the exact 160-byte frame, including actual RCX/R11/RSP,
and calls HIA. The PIT path saves the same register order after the hardware
five-word privilege frame, verifies the PIC in-service bit, acknowledges it,
and masks the one-shot timer. Both receive only action 0, 1, or 2 from HIA.
Other full-width values fail closed. The action selects a protected saved
frame, the unchanged IRET admission and CR3 admission providers run, and the
complete frame is copied to the actual RSP0 stack for IRETQ. No arbitrary
returned pointer chooses a continuation.

The status destination is exactly four bytes at user address 0x600100. Its
parent page is physical 0x600000. A supervisor-only RW/NX alias at 0xa00000
must resolve to that same page in both roots; child user 0x600000 instead maps
to physical 0x800000. HIA receives the parent alias as a complete 4096-byte
view and performs the four-byte store itself. This is a fixed owned-page
copyout, not a general user-pointer implementation. All page tables, native
text, authority, observations, and four stacks must be disjoint from both
user backings and the parent's physical alias target.

Before the first entry, the fixture clears the first 12288 bytes of each
owned user backing and restores the two fixed stack canaries. The HIA status
view remains exactly 4096 bytes. This initialization makes the final complete
data and stack-page snapshots independently comparable without assuming
unobserved host allocator contents.

## Normal timelines

Eight authored cases cross child-exits-before-wait versus parent-blocks-first,
ANY versus exact child PID, and exit60 versus single-thread exit_group231.
They also carry full-width exit codes and raw high option bits through the
actual user registers. The original HIA raw planner performs normalization.
The same images are intended for PC and Q35 only after full-image review.

The parent's first WNOHANG executes before the timer is armed and returns zero
without modifying the status sentinel. The real PIT then transfers A to B.
In one timeline the child exits immediately. In the other it yields normally,
the parent enters a blocking wait, and HIA records WAITING without returning
that pending call to CPL3. The child later exits; HIA removes it from the
runnable set, invokes the original terminal publisher, recomputes and consumes
the parent's wait, writes status, and restores the original saved parent
continuation. The parent observes PID/status and preserved GPR/RSP canaries,
then repeats wait and observes ECHILD. Its final normal exit stops the fixture.
Resources remain reserved and no task slot is reused.

Instructions after either normal exit contain only legal owned-page stores.
The final observation requires those stores to remain zero. No UD2, invalid
pointer, protected-page experiment, software breakpoint, instruction rewrite,
or deliberate fault is a success mechanism. Every exception path fails.

## Evidence boundary and pending gates

Each planned HIA entry is surrounded by a protected trace containing its
actual full raw frame, all 1280 authority bytes, and all 4096 parent-page
bytes before and after the call. Hardware root/RSP and selected-slot values
are observations, not inputs used to manufacture identity. A later ordinary
oracle must compare these complete roots and separately account for normal
user writes and the test's parent-resumption barrier. The journal does not
authorize additional calls or substitute a modeled ledger for actual entry.

The image builder can emit `STATIC_PROVED` only after complete physical-layout
and transport binding and all four actual image stack bounds pass. It still
records zero subject entries and zero guests. Read-only post-halt observation
and independent complete trace comparison remain required before any runtime
PASS. An unfinished or failed proof cannot authorize a guest. The stack policy
stays three times the actual maximum plus 4096 bytes. Standalone 58480-byte
qualification of the ordinary graph is not reused as a whole-image proof.

The generated bootstrap also changes the existing IDT request values before
its first LIDT: every non-IRQ0 vector uses IST1, while vector 32 keeps IST0 and
the actual TSS RSP0. Its later vector-6 update and exact readback also require
IST1. This avoids silently analyzing early #UD on the boot stack as if it
already used the later fault reservation. Native IDT provider bytes remain
unchanged. Before the TSS and IDT have been established, normal bootstrap
admission remains a precondition; the fixture does not claim recovery from a
fault before its architecture exception entry exists.

The actual image CFG check also rejects native CALL instructions with a
misaligned RSP. It identified the original reservation helper's missing
eight-byte alignment pad; the private generated copy now adds that pad and
restores it before its sole normal RET. The original ring3 preparation helper
gets the same entry pad. In these fixed positive flags it never returns: it
jumps to `task_pair_start64`, which deliberately establishes the boot stack
root again and discards that old call frame. The checker treats an absolute
stack-root switch as a nonreturning handoff, not as permission to RET through
a discarded frame. Original helper files and every HIA provider stay intact.

The independent fixture checker preserves the original native analyzer's
function body byte for byte except for one explicit additional case: the
exact bytes `48 f7 d0` with decoded operands `not rax`. Its source binding
compares the complete old and derived function bodies and records their
hashes. No other unary operand, stack instruction, alignment rule, recursion
rule, or native call bound is relaxed. It saves and rereads the full native
disassembly for all 19 original objects; this image contains exactly three
such register-only instructions. The separate assembly CFG walk covers the
fixed positive bootstrap flags, actual entry stacks, nonreturning root
changes, and final IRET transport. It also rejects a reachable legacy fault
probe or software interrupt as a route to fixture success. These are static
proofs; they do not report hardware observations or execute refusal paths.
