# Activation-start runtime and explicit bootcall image composition

This candidate extends the complete 90-object runtime with one contract-6 HIA caller. It moves the IDT and TSS activation counters, full-width status publication, ordered calls and IDT-refusal short circuit from the boot assembly into `native_disk_init_activation_start`. Original privileged terminals remain byte-for-byte preserved after their existing public-symbol rename. They have no native ABI metadata section; this integration does not invent one.

## Exact runtime boundary

The public call is `(observation: mutbuf, idtr: u64, selector: u16) -> u64`. Assembly supplies the existing 32-byte `activation_state`, the original `idt_ptr` scalar, and selector 32. It contains one 24-byte argument sequence, one direct call, and a nine-byte full-RAX refusal guard. The guard precedes the existing RSP observation and memory-admission sequence. All previous descriptor request bytes, 256 executable vector targets, bootstrap GDT, GDTR and IDTR values remain mandatory image checks.

The physical observer requires the exact resident mutable observation and ten-byte readonly IDTR roots, their original RW/RX load permissions and exclusion from all four active stacks. It proves adjacency to the existing late state fields without adding resident storage. The compiler does not prove this physical authority.

The two original terminal objects are selected from the preserved 90-object inventory, matched to the component's pinned kernel compilation and rename-only receipts, then bound in full in both final ELF encodings. The original ordinary graph inventory is unchanged. Contract-6 composition is an explicit runtime observer, not a native mixed-profile prelink gate.

## Separate composition observer

`tests/disk_init_bootcall_image_binding.py` implements version-one image custody outside the locked compiler closure. `tools/bootcall_contract.py` remains unchanged. Standalone component links still use its strict single-object metadata observer.

An image inventory contains the entire ordered native object list and an independently authored, explicitly ordered list of bootcall objects with their signatures. The observer rereads every raw object and hash, finds the actual bootcall sections only to compare them against that declared list, and rejects unknown extras. Every declared object passes the original contract inspector. Import names must resolve to a different owner in the same complete native inventory.

The final `.hia.babi` is PROGBITS, has flags zero, address zero and alignment eight, and must equal the original documents concatenated in actual link order. Each v1 document has length `32 + 320 * records`, so no inter-document padding is admitted. The linker explicitly retains the section outside all load segments.

The observer binds every native export's attributes and address, every supported direct-call relocation and every byte of every native text body. Native text intervals must not overlap. ELF64 and ELF32 containers must produce identical bindings except for the container-bit field. The ELF32 artifact still contains x86-64 machine code; it is not a 32-bit compiler backend.

The 91-layer `linked_binding(..., bootcall_objects=None)` default admits only its own single caller. An enclosing layer may pass an explicit complete context, after independently checking that context against its top-level native inventory. The 91 layer continues to own its exact 91-object prefix and its independently authored caller signature. Extra objects are never inferred and accepted automatically.

## Authored qualification

These are required checks, not execution results:

- The existing activation component and host campaign remain required. Host controlled imports do not count as privileged terminal execution.
- `test-disk-init-activation-start-binding` contains 78 refusal controls over predecessor receipts, exact source closure, terminal custody, actual argument/call/guard bytes, whole native text and relocations, metadata, observation layout and stack exclusions.
- `test-disk-init-bootcall-image-binding` double-compiles a harmless no-import bootcall peer using the released compiler, seals and statically links all current runtime objects plus that peer, and proves the resulting actual multi-document image in both ELF encodings. The peer is a validation fixture and is not appended to the production runtime.
- Its 56 refusal controls include omitted, extra, reordered and duplicate inventories; wrong independent signatures; altered actual metadata payloads and section headers; native symbol attributes; and changed peer text. It also checks that the unchanged single-object observer rejects the multi-object image.
- Both tests reread original inputs and outputs. Neither loads or executes the privileged images on the host.

The full native compiler release, exact image build, all retained guest campaigns and complete boot-stack proof remain gates. The boot stack stays 65,536 bytes with the existing three-times bound plus 4,096-byte reserve. No stack policy or ordinary admission capacity is relaxed. Current numeric stack bounds and guest success must come from the actual candidate run.

## Commands

After released compiler qualification, the existing `disk-init-runtime` target also takes `HEPTA_BOOTCALL_COMPILER_DIR`. Its cache receipt includes the additional compiler argument. New targets are:

```text
make test-native-disk-init-activation-start
make test-disk-init-activation-start-binding
make test-disk-init-bootcall-image-binding
```

All pre-existing runtime and negative-variant targets remain required. A source-only candidate with no released bootcall lock is not a qualified or runnable release.
