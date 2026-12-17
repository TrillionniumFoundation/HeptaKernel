# Native HIA callback completion in the disk runtime

The disk runtime calls the original `native_disk_init_callback_finish`
after an ordinary successful native syscall bridge return. The original 90
native objects remain byte-identical and one additional disjoint-profile
object owns completion publication.

The callback passes the captured frame as a 160-byte read-only view, the
existing resident runtime as a 512-byte mutable view, and the complete
captured-frame address as a 64-bit scalar. The caller checks the complete
64-bit component status. On success it reloads the original frame address
into RAX before the unchanged six-register restore and RET. The released
capture entry then validates and restores the user frame through its
existing SWAPGS/IRETQ tail.

The HIA owner performs the original five publications in order: phase 13,
the full syscall result, the wrapped completion counter, the returned-frame
address and phase 11. The terminal-exit and fatal-refusal branches retain
their separate behavior. No new resident allocation or stack-capacity
increase is required.

## Binding and stack verification

The native build retains the complete observer-runtime receipt, compiles
the original completion source twice, admits its exact ABI and binds the
complete text and metadata of all 91 native objects in both final ELF images.
The completion transport check binds all 27 argument bytes, the direct call,
the full-width status branch, the complete RAX reload and register restore.

The syscall stack proof consumes the complete normal capture-return tail
and the existing terminal-exit and fail-stop routes. Its completion bound
includes the original 224-byte callback debt, an 8-byte return address and
the whole export's transitive bound. The capacity policy remains three
times the maximum live debt plus a 4,096-byte reserve within the original
262,144-byte syscall stack.

The dynamic frame occupies the top 160 bytes of the syscall stack, above
the callback's saved registers and all completion call frames. The writable
runtime root is outside all four active stacks. The actual loaded images
are checked against both the physical layout and instruction bindings.

## Reproduction

With the pinned producer directories available:

```sh
make test-native-disk-init-callback-finish \
     test-disk-init-callback-finish-binding \
     test-disk-init-syscall-exit-stack \
     test-disk-init-runtime test-disk-init-process \
     test-disk-init-runtime-readonly
```

The full runtime workflow retains all 82 predecessor targets and adds the
completion component and binding checks, for 84 targets. Its exact-source
execution and retained results are required separately from static build
success. The stack-controls suite retains its original 57 checks and adds
23 completion and normal-return checks. The completion binding suite adds
56 independent rejected transport, object, metadata and physical-layout
mutations; those changed executables are never loaded or run.

The runtime still assumes one BSP, stable resident roots and no nested
callbacks or concurrent mutation. This change does not add a scheduler,
general fault recovery, complete Linux process semantics or full Linux
compatibility. All full-rewrite obligations remain open until their
separate acceptance requirements pass.
