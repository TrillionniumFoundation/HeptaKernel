# Isolated TLS callback source and transport draft

This checkpoint supplies a source replacement for the runtime98 callback and
an exact-byte observer for the eventual generated image. It does not edit
the default `arch/x86_64/disk_init_boot.S`. The new source fragment and
`assembly_source()` bind the complete old boot source, original callback,
replacement fragment and resulting full source by exact hashes. Only that
callback interval changes. The author ran no assembler, linker, subject or
guest; the machine bindings below remain future build requirements.

## Control flow and returned values

The original six callee-saved pushes, eight-byte alignment, CLD and HIA
callback observation are retained. Owner entry follows the observer's
full-u64 success guard, using the real protected context and an opaque LEA
of the original GS descriptor. First registration belongs to the original
admitted callback after its capture SWAPGS and stack selection.

The old NONBLOCK begin follows successful owner entry. The dispatcher gets
the original frame, legacy user alias and complete context. Full-u64 result1
invokes the original bridge; result0 selects an explicit zero bridge status.
Every other full-u64 result stops at the original fatal path.

The bridge's u32 result is saved in EBX. RBX is already saved by the callback
and is subject to the original public SysV preservation contract. Completion
receives that original u32 through R8D and returns its own u64 admission
status. Only zero reaches NONBLOCK end. End receives the preserved EBX value,
not completion's RAX. A completion integrity refusal stops before sidecar
cleanup; it does not claim rollback or permit a user return.

| New call | Register words | Argument instruction bytes |
| --- | ---: | ---: |
| Owner entry |3|19|
| TLS dispatch |6|35|
| Completion admission |5|27|

The binder constructs the complete prefix from actual symbols in both ELF
images, including branch targets, whole-width comparisons and both u32 moves.
Original terminal/refusal selection remains. The unchanged callback finisher
still has its full-RAX success guard, captured-frame reload into RAX, original
saved-register unwind and RET. Zero admission is never the returned frame.

## Roots, hardware history and exclusions

The owner uses context[119200,120224), immediately after the old160-byte
NONBLOCK sidecar. Both actual images must bind its complete protected context
parent, initial zero bytes, unique RW/NX load and exclusion from all four
fixed stacks. Raw160 intentionally occupies the original captured stack
prefix, above the callback's return address,56 saved/alignment bytes and
every later native frame. The context, GS descriptor, captured pointer slot
and original copy backing remain outside those stacks.

Address0x600000 is the old first-copy-page alias. The helper retains the
complete8192-byte physical parent and its second-page offset. This numeric
check does not prove a live mapping. Original paging, CR3 transport and
usercopy ownership must remain separately verified. The GS symbol/range
check similarly does not prove current active GS: actual original installer,
MSR setup, capture SWAPGS and selected callback history are mandatory.

The fixed singleton must exclude nested callbacks, NMI/debug/SMI/MCE,
migration, other CPUs and asynchronous observers. No private HIA byte-store
sequence is described as atomic publication. Initial zero bytes are not
a registration or task-authority receipt.

The old context prefix remains mutable under its existing owners. TLS GET
can use the original eight-byte copy stage. Guest oracles must predict the
complete owner and copy-protocol state while continuing to compare every
retained byte; no new interval may be masked out.

## Remaining actual integration gates

The complete graph must preserve all98 objects and add the caller, original
snapshot, original SET and original dual-export arch-prctl planner:102 objects
and30 top-level assembly call sites. All six imports require complete original
metadata/text custody and exact relocated targets. Contract9 is not an
ordinary prelink graph.

Every new synchronous call has derived224-byte callback debt plus8 for its
return and the actual whole-image transitive callee bound. Sequential peaks
are combined by maximum. The262144 syscall reservation and3x+4096 rule stay
fixed. Neither local caller frames nor standalone SET bounds replace the
complete mixed graph. Its kernel-TLS instructions need the separately
qualified analyzer explicitly; the released canonical checker must remain
unchanged and must not be monkeypatched.

All original boot/fault/IRQ/normal/exit checks and regression targets remain.
Successful exec is absent:59/322 admit only full-u64 errno -4095..-1.
Unknown arch-prctl options remain compatibility HOLD. This source checkpoint
awards no mixed-stack, current-task, default158 or full Linux qualification.
