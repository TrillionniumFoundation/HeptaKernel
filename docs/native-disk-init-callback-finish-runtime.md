# Native HIA callback completion in the disk-init runtime

Runtime91 added the unchanged `native_disk_init_callback_finish` component to
the preceding 90-object image. Its 91st native object owns ordinary successful
SYSCALL completion: phase 13, full-width syscall result, wrapped completed-return
counter, returned-frame scalar, and phase 11. The terminal-exit publisher and
bridge-refusal path keep their existing owners.

## Original runtime91–97 transport

After the bridge returns status zero, the architecture boundary supplies the
captured 160-byte frame, the resident 512-byte runtime root, and the same frame
address as the fifth machine argument. The complete 64-bit component result is
checked before the captured-frame address is reloaded into RAX. The existing
saved-register epilogue then returns that address to the native capture routine.
The component's zero status and the architectural frame return have distinct
roles. Exact-byte binding checks the actual transport in both ELF images.

The component has no external imports. Its original runtime layer preserves all previous
90 object identities, rereads the complete predecessor report, and binds the
added object's full text and ABI metadata into both final images. Physical
binding keeps the runtime root outside the syscall stack and the captured frame
inside its owned 160-byte capture prefix. Exclusive single-BSP ownership and a
stable captured-frame slot remain entry preconditions.

Runtime98 retains that exact object and adds the ordinary HIA
[callback dispatcher](native-disk-init-callback-dispatch-runtime.md). The
architecture supplies the complete bridge status in the sixth argument; the
dispatcher owns its classification and invokes the unchanged finish provider on
the normal path. The production caller checks full64 action 16 and full64 zero,
then restores the same captured-frame return and saved-register epilogue.

## Stack accounting

`tools/check_disk_init_callback_finish_stack.py` composes the current terminal
exit proof with a check of the normal completion branch. It derives the original
224-byte callback checkpoint, measures every reachable instruction and helper in
the completion component, includes the dispatcher and its reachable provider
depth for the current normal path, and checks the exact
register-restore sequence through callback RET. The requirement remains three
times the largest path bound plus 4,096 bytes within the original 262,144-byte
stack. Completion refusal uses the already-bound same-stack fail-stop path.

This proof ends when the callback returns to native capture. Native post-callback
frame validation and IRET, interrupt nesting, SMP, arbitrary memory safety and
compiler correctness retain separate obligations. Static proof files carry zero
guest-execution credit; executed guest campaigns have their own reports.

## Reproduction

With the repository's unchanged locked compiler profiles available, build the
runtime and run the following targets:

```sh
make test-native-disk-init-callback-finish
make test-disk-init-callback-finish-transport
make test-disk-init-callback-finish-binding
make test-disk-init-callback-finish-stack
make test-disk-init-runtime test-disk-init-process test-disk-init-runtime-readonly
```

The component campaign checks full-width results, counter wrapping, preserved
frame and runtime bytes, and exact shape refusals. The finish host transport
retains the original runtime97 suffix and receives no runtime98 transport
credit. The separate callback-dispatch transport campaign copies the current
production suffix and checks the returned frame address. Binding
and stack controls inspect changed local fixtures without executing them. The
guest campaigns must bind the exact freshly built image and the qualified QEMU
binary before any runtime qualification is reported.

Whole-Linux acceptance remains `HOLD`. This component removes one assembly-owned
policy segment from the actual runtime while retaining the architecture's
register-restore boundary.
