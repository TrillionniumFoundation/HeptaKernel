# Native HIA fault publication in the disk-init runtime

The default runtime now routes the existing fatal exception record through the
original `native_disk_init_fault_publish` HIA object. The architecture entry
captures the interrupted registers and four control registers; HIA copies the
frame and control words, publishes phase 15 and forms the full-width diagnostic.
The original stop reporter and terminal halt remain downstream.

## Exact transport and ownership

The normalized hardware/error/vector frame and fifteen saved general registers
occupy 176 bytes on the private IST1 stack. The entry reads and pushes CR4, CR0,
CR3 and CR2 in that order. The resulting contiguous 208-byte capture consists of
CR2, CR3, CR0 and CR4 at offsets 0, 8, 16 and 24, followed by the original
176-byte frame at offset 32. It uses the existing stack; it adds no resident
storage or new physical allocation.

The ordinary native call receives three pairwise-disjoint roots:

| Root | Extent | Ownership during the call |
| --- | ---: | --- |
| Capture at `fault_top - 208` | 208 bytes | Read-only stack snapshot |
| Existing `fault_record` | 256 bytes | Mutable publication record |
| Existing `exec_fetch_context`, aliased by `runtime_state` | 512 bytes | Mutable runtime observation state |

The original HIA source and object are preserved. The publisher writes all 176
frame bytes and all 32 control bytes, preserves the record's final 48 bytes,
and changes only the phase word of the runtime root. Its returned diagnostic is
`((vector << 32) modulo 2^64) OR error`. Every error-word bit is retained. Zero
and the u64 representation of -22 can both be valid diagnostics; the runtime
does not interpret the scalar as a success/refusal flag.

After the native call, the entry discards exactly the added 32 control bytes.
It reaches the unchanged `fatal_status` with the original stack pointer
`fault_top - 176` and the diagnostic in RAX. There is no return to the faulting
user instruction. The exact machine transport is declared in
`compatibility/disk-init-fault-publish-runtime-abi.json`.

## Native and physical binding

The new build layer retains all 87 predecessor object paths and hashes, then
adds the one original fault-publication object. Its separate ordinary admission
graph remains one object, one ABI record and zero external relocations at the
existing capacity of 24. Complete original text and ABI metadata are bound in
both the ELF64 executable and its ELF32 loading container.

The runtime verifier binds all six machine arguments, the direct native call,
the full-width return, the 32-byte restoration and the immediate fall-through.
The separate fault-stack proof binds the hardware frame, all trap stubs, every
capture instruction, the entire publisher and the downstream stop-report call
graph. It keeps the 16,384-byte stack, the three-times-bound policy and the
4,096-byte reserve unchanged. A standalone component stack result is not used
as a substitute for this complete proof.

## Validation commands and attribution

The following commands consume a freshly built runtime and its exact component
report; each output directory must be new:

```sh
python3 -B tests/test_disk_init_fault_publish_transport.py \
  --native-report COMPONENT_REPORT --output TRANSPORT_OUTPUT
python3 -B tests/test_disk_init_fault_publish_runtime_binding.py \
  --runtime-report RUNTIME_REPORT --output BINDING_OUTPUT
python3 -B tests/test_disk_init_fault_stack.py \
  --runtime-report RUNTIME_REPORT --output STACK_OUTPUT \
  --capture-kind hia-fault-publish-v1
```

The transport test copies the production ordinary argument/call/restore block
verbatim into a host wrapper. The wrapper supplies synthetic captured bytes on
an ordinary allocated stack and calls the original native HIA object. It checks
the returned diagnostic, every root and guard byte, the unchanged stack capture,
callee-save registers and the exact restored stack pointer. Separately counted
shape refusals use small fully allocated roots. These tests perform normal host
returns only; they execute no control-register reads, processor exceptions,
privileged terminals or guest code.

The binding test changes only private copied images and receipts and executes
none of them. It checks that altered arguments, targets, restoration, native
text and metadata are rejected. The existing component semantic campaign and
PC/Q35 runtime campaigns remain separately attributed. In particular, the
ordinary RO/NONE permission cases in `test_disk_init_mprotect_faults.py` compare
the actual saved frame, CR values, complete official memory ownership state,
terminal stack and lack of a user return after a real guest fault.

Test plans and commands are not execution receipts. The retained run reports
identify the exact source, image, tool and call counts actually observed.

## Scope

This is the existing first, non-reentrant, nonrecovering exception route after
successful IDT and task-register activation. Its proof assumes the correct
architectural error-code frame and resident nonoverlapping roots. A second
exception during handling is outside this contract. Nested recovery, NMI and
machine-check service, IRQ stack qualification, early boot fault handling,
general process scheduling and full Linux compatibility remain separate work.
