# Initial-task callback owner guard

`native_disk_init_task_owner_guard` adds the readonly admission check needed
between the existing callback prologue and any owner-dependent frame dispatch.
The source is inactive. It does not change assembly, the runtime image, or the
current task selected by the actual kernel.

## Input and result

The entry receives one readonly owner128 view and three u64 scalars: the actual
incoming frame address, the actual callback RSP at the original observation
point, and the linked callback entry address. They occupy five machine words
under the unchanged link-views transport. The return is u32; effects are read
and trap. There are no imported functions, writes, retained views or pointer
dereferences through the scalar arguments.

| Result | Meaning |
|---:|---|
| 0 | All conditional owner and callback relations match |
| 1 | Owner view is not exactly 128 bytes |
| 2 | Owner is not a valid constructed initial-task record |
| 3 | Incoming frame differs from syscall stack top minus 160 |
| 4 | Observation-point RSP differs from syscall stack top minus 224 |
| 5 | Actual linked callback differs from the stored callback entry |

The order is shape, complete constructed-record format and geometry, incoming
frame, observation-point RSP, then callback identity. Every result preserves
all input bytes. A zero result describes these relations; it cannot establish
the provenance of a caller-supplied record by itself.

## Exact helper lineage and bounds

The original `owner_bound_record_valid` and `context_read` functions are copied
byte for byte from the frozen initial-task owner source. The owner must have
magic HIATOW01, version/state/incarnation/TID/TGID 1 and PPID/parent 0. A retired
state2 record is refused. The original initial RIP/RSP and complete owner
geometry predicates remain intact.

The validator establishes an aligned syscall stack of exactly 262144 bytes,
with base at least 1048576 and top at most 6156288. Therefore the two new top
subtractions by 160 and 224 cannot wrap. Owner reads are limited to its existing
sixteen words, followed by rereads of offsets80 and96. The shape check precedes
every byte read. The graph has no write instruction or external call.

## Actual callback argument binding

The frame at owner+104 is the initial user frame, context+32. It must not be
used as the current SYSCALL frame. For the existing single-BSP, non-nested
capture path, that current frame is syscall_top-160.

The original assembly callback saves six registers and then subtracts eight
bytes for alignment. Together with the incoming CALL return word, this is
64 bytes below the current frame, giving syscall_top-224. The author verifies
the exact existing six pushes, alignment subtraction and CLD prefix. The
160-byte incoming capture extent remains an admitted-entry precondition from
the existing architectural path; this source author does not prove that path.

The caller must supply RSP measured before calling this guard. RSP observed
inside the guard already includes another CALL return word and is not the
required observation. Saving the incoming frame in a callee-saved register
does not change this measurement, but any new stack allocation must be
accounted for explicitly in the actual caller and complete stack proof.

A future integration must pass the unique linker-owned owner128 allocation,
preserve the actual incoming frame argument, use the linked syscall_callback
symbol, and call this guard before the callback observer and before both
owned-memory and legacy fallback dispatch. The observer currently records
unvalidated numbers; its output is not a substitute for these actual entry
arguments. Failure must prevent dispatch and use a defined fail-stop path.

## Lifetime and authority obligations

The owner must have been published only by the original context-start
composition, remain resident and exclusively owned, and be retired on both
terminal outcomes16 and18. No arbitrary record, copied snapshot, forged
callback number or zero/reinitialized allocation is an authorized owner.
This source cannot inspect a borrowed root's physical address, so the exact
linked image and trusted callsite must establish those facts.

This guard does not validate CS/SS/RFLAGS or user frame contents, establish an
MM generation, perform usercopy, manage resource limits, change CPU context,
provide synchronization, or prove an ordinary architectural return. Nested
entries, multiple CPUs, scheduling, exec, and task-slot reuse require distinct
protocols. The default dispatch is unchanged and full Linux acceptance is HOLD.

The ABI and conditional proof bind every original source and helper. Source
authoring and static graph checks are recorded separately from any later
bounded source model, exact compiler result, linked-image proof or runtime run.
