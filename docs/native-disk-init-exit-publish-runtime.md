# Native disk-init exit publication in the complete runtime

This slice adds one ordinary HIA object after the complete 93-object stop-start
runtime. It moves the two full-width terminal diagnostic copies and the final
phase-16 publication from assembly into
`native_disk_init_exit_publish`. The original native frame bridge still
owns descriptor cleanup, process-state transition and the terminal process record.
The exact successful selector remains its u32 return value 16. No other return
status is reinterpreted as process termination.

The source, one-object native prelink gate and independent host campaign are
described in [the component contract](native-disk-init-exit-publish.md). This
runtime change adds no imported provider, privileged terminal or compiler profile.
The complete original 93 objects, including all three separately admitted bootcall
callers and their original complete terminals, remain byte-identical.

## Existing storage and exact transport

The new read-only view is the 32-byte process record inside the already owned
122,880-byte system context. Its start is system-context offset 79,280, equivalently
frame-bridge offset 13,680. Its upper bound is the original frame-bridge end.
The mutable 512-byte runtime view is the original `exec_fetch_context` /
`runtime_state` root at 0x400070. These roots are disjoint, lie in the
original writable, non-executable PT_LOAD, and exclude all four active stack
reservations. No resident root is inserted or relocated.

Assembly supplies exactly four machine argument words in the original SysV
register order: process base and 32, then runtime base and 512. The new direct
call has an exact 24-byte argument prefix and a full-RAX nonzero guard. A refusal
enters the existing fail-stop path on the current syscall stack. Success reaches
the unchanged CLI followed by the existing HLT loop. The normal callback return
path, every trap stub, original process guest oracle and original usercopy/VM
providers remain in place.

The original bridge's `cmp eax, 16` and conditional branch are bound in both
ELF encodings, as are the new argument bytes, call displacement, full-width
refusal guard, CLI and HLT-loop target. The ordinary caller's entire actual native
text is reread from its admitted raw object and compared in both final ELF64 and
ELF32 images. Existing bootcall metadata composition receives the complete
explicit 94-object inventory but keeps the same three original contract-6 objects;
this ordinary leaf does not create or impersonate a privileged metadata record.

## Stack proof on the actual callback

This is the first additional HIA call on the terminal syscall-exit branch. A
standalone function measurement cannot establish its runtime stack safety. The
complete builder and every verifier/cache readback therefore require the
separate [syscall-exit stack proof](native-disk-init-syscall-exit-stack.md), in
addition to the unchanged boot and synchronous-fault proofs.

The syscall proof binds the released native capture object, exact GS/setup
transport, both final images and every original native object. It derives the
callback checkpoint from actual instructions: 160 bytes of synthetic user state
and GPR saves, an 8-byte callback return address, 48 bytes of callback callee saves
and 8 bytes of alignment. The derived 224 bytes become the existing-stack prefix
for the complete native bridge, new publisher and same-stack fail-stop paths.
The original reservation remains 262,144 bytes and the required bound remains
three times the maximum plus 4,096 bytes. The caller's source contains no native
stack arithmetic.

The proof covers the current single-BSP legacy CPL3 SYSCALL exit branch under its
stated architectural and ownership preconditions. It does not qualify ordinary
user return, IRQ/NMI nesting, FRED, shadow stacks, arbitrary concurrent mutation,
or full Linux process semantics. Its positive proof and rejection campaign do
not execute changed images.

## Build custody and preserved qualifications

`tests/disk_init_exit_publish_runtime_build_support.py` reads the sealed
93-object predecessor JSON receipt rather than accepting an embedded mutable copy.
It appends precisely the twice-compiled ordinary caller, preserves the predecessor
path/hash prefix and all previous gates, and adds exactly one closed graph of size
one through the unchanged capacity-24 native gate. Its single ABI record and zero
external relocations are required. The complete native and source inventories,
compiler receipts, raw objects, predecessor JSON, linked text and resulting report
are reread at verification.

The full builder preserves all thirteen compiler arguments, including the
separately qualified compact import compiler. This slice does not release or
fabricate any compiler lock. It preserves the existing failure-log visibility,
cache serialization, old component/guest Make targets and all original policies.
Only current full-runtime object-count assertions advance from 93 to 94;
historical layer counts retain their original meaning.

## Authored qualification and limits

The focused runtime binding campaign contains 80 static rejection controls. They
cover predecessor receipt custody, original object-prefix preservation, exact
component/source/compiler/native-gate receipts, both final ELF encodings,
whole-caller native text, process and runtime root geometry, all four original
stack extents, PT_LOAD permissions and resident-root preservation. Changed
images are retained with a hashed artifact manifest and are never executed.

The independent syscall proof campaign contains 47 additional rejection controls
covering entry bytes, stack effects, exact original native text, meaningful native
capacity/alignment/recursion/indirect-call defects, physical inventory, policy
relaxation and legacy/new path confusion. The unchanged component host campaign
requires 240 original-caller entries plus 25 compiling controls. Its two protected
memory probes observe partial publication order; they do not qualify faulting
guest memory as an admitted runtime input.

Make exposes the additional gates:

- `test-native-disk-init-exit-publish`: the original component host campaign.
- `test-disk-init-exit-publish-binding`: the 80 exact-image rejection controls.
- `test-disk-init-syscall-exit-stack`: the mandatory HIA-path stack proof and 47 controls.

The existing `test-disk-init-process` guest campaign remains unchanged. It must
still observe complete original process/runtime/user-memory results and terminal
CPL0/CLI/HLT behavior. The default runtime stack proof refuses the legacy assembly
publication path; a separate explicitly requested legacy mode exists only to
qualify the checker against an older preserved baseline.

This is an authored source candidate. It makes no native compilation, host,
QEMU, full-matrix or Linux-acceptance PASS claim. Actual image bounds and execution
receipts must come from the exact candidate after its required compilers and
all preserved gates run.
