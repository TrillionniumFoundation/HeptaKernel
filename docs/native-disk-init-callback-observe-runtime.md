# Native HIA syscall callback observations

This slice appends one ordinary HIA object after the complete 94-object
exit-publication runtime. It replaces the five original callback observation
writes after the saved-register prologue: captured-frame slot, frame-pointer
diagnostic, callback RSP diagnostic, wrapped callback count, then phase12.
The original native architectural capture, frame bridge, terminal publisher,
normal user-return path and fail-stop providers remain byte-identical.

The caller is `native_disk_init_callback_observe`. Its mutable roots are the
existing runtime512 and captured-slot8. Its other parameters are opaque full-u64
frame/RSP values. The signature expands to six SysV machine words. It has no
imports, raw privilege or pointer extraction. Both lengths are checked in full
before any payload read or write.

## Actual architectural values and preserved order

After the original six callee-save pushes, SUB RSP,8 and CLD, assembly moves
incoming RDI into R8 and current RSP into R9. It then supplies the runtime/slot
roots and exact lengths in RDI/RSI and RDX/RCX. The exact 30 argument bytes,
direct call, full-RAX refusal guard and adjacency to unchanged bridge arguments
are bound in both ELF encodings.

The frame scalar is the original native pointer after 160 bytes of synthetic
state and GPR saves. RSP is read before the observer CALL creates its return
slot or native frame. The separate stack proof derives it as syscall_top minus
224 from actual capture/prologue instructions. HIA records these values without
validating or dereferencing them; ordinary scalars are not architectural authority.

Success reaches the original bridge, which reloads its raw-frame pointer from
the same captured slot and receives the same frame160, user-copy4096 and
context122880. Nonzero observer status enters the existing same-stack fail-stop
path before any bridge call. The component's sole nonzero result is shape
refusal; fixed admitted assembly roots have the exact lengths.

## Existing root geometry

The runtime remains `exec_fetch_context == runtime_state == 0x400070`, 512 bytes.
The slot remains the separate captured_frame resident root at
`user_context_end == user_context + 192`, eight bytes long. The current
user_context starts at irq_top, so the slot lies beyond that active stack.

Both roots retain the original writable, non-executable PT_LOAD owner. They are
disjoint and exclude boot, fault, syscall and IRQ reservations. The runtime's
480 bytes outside phase16, count32, RSP184 and frame192 remain unchanged. All
eight slot bytes receive the full frame scalar. No root, request, stack or mapping
is added or relocated.

## Native and compiler custody

The wrapper checks the SHA-bound complete 94-object predecessor JSON and
preserves its ordered path/hash prefix. It appends exactly the twice-compiled
ordinary observer. The unchanged capacity-24 native gate admits its one-object
graph, one ABI record and zero external relocations. All previous ordinary gates
and three privileged bootcall callers retain their original qualification.

The unchanged bootcall composition helper receives all 95 native objects and
the same three contract-6 metadata documents. The observer adds no privileged
document or mixed-profile native gate. Its complete native text, including all
private helpers, is bound from its raw object into both final ELF encodings.
Source/compiler/object receipts, predecessor JSON and retained artifacts are
reread at verification. All thirteen compiler arguments remain in place. This
slice changes no workflow, release lock, old compiler profile, capacity or provider.

## Mandatory callback stack proof, version 2

The proof explicitly distinguishes `original-assembly-observation-v1` from
`hia-callback-observe-v1`. The v2 default requires the HIA observer. Explicit
legacy mode binds all five original observation instructions and refuses new
observer exports or partial labels. The exit-publication mode remains a separate
explicit choice. The captured-slot root is now included in the exact disjoint
view inventory.

The unchanged native Analyzer computes the observer's complete reachable bound.
The top-level maximum includes 224 plus its CALL return slot plus that bound,
separately from the complete bridge, publisher and same-stack fatal alternatives.
The observer is not treated as stack-free or added unconditionally to unrelated
later peaks. All paths retain 262144 bytes and the requirement of three times the
maximum plus 4096.

Build, verification and cache readback recompute the v2 HIA callback proof and
require a positive observer transitive bound. Boot and synchronous-fault analyzers,
policies and reservations stay unchanged. The v2 syscall campaign retains all
prior controls and adds observer transport and wrong-callback-mode controls:
57 for the HIA observer, 48 for an explicitly selected legacy callback baseline.
These are authored requirements pending an actual image.

The scope remains the current single-BSP legacy CPL3 SYSCALL callback prefix and
terminal-exit/fail-stop branches. Normal user return, nested entry, IRQ/NMI,
FRED, shadow stacks and general Linux process semantics gain no qualification.

## Rejection controls and retained execution gates

The runtime binding campaign requires 96 static rejections: predecessor,
source/compiler/gate custody; 26 exact transport changes in each ELF encoding;
whole added native-text changes in each encoding; and physical root, stack,
permission and resident-owner defects. Copied changed images are retained in a
hashed manifest and never executed.

The prior exit-publication test accepts the explicitly verified enclosing image
inventory while retaining its historical 94-object layer and all 80 controls.
Every previous component and guest Make target remains. Two targets are added:

- `test-native-disk-init-callback-observe` runs the independent component host
  campaign. Its protected-page probes are host observations only.
- `test-disk-init-callback-observe-binding` runs the 96 exact-image rejections.

The syscall-stack target explicitly selects both HIA modes. Existing process,
VFS/usercopy, memory and fault guest campaigns remain required. Only current
full-runtime count assertions advance from 94 to 95.

This candidate claims no native compilation, host execution, QEMU success,
full-matrix PASS or general Linux acceptance. Actual bounds and execution
receipts require the exact candidate, released required compilers and all
preserved native/guest gates.
