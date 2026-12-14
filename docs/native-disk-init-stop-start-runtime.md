# Stop-start runtime integration

This candidate extends the complete 92-object runtime with one contract-6 HIA caller. It moves original fatal-status publication, the stopped marker, report-call counting, phase reading and full provider-result publication out of the fatal assembly block. The original privileged stop-report terminal remains unchanged.

This is authored integration pending the released compiler and exact runtime qualifications. Host controlled imports do not count as execution of the privileged terminal, and a source candidate does not establish either stack bound or guest success.

## Source and machine boundary

The public signature is `native_disk_init_stop_start(runtime: mutbuf, observation: mutbuf, status: u64) -> u64`. The roots are the original 512-byte runtime context and 16-byte stop-report observation. The five machine argument words occupy RDI/RSI, RDX/RCX and R8.

Assembly retains this architecture envelope:

1. Disable interrupts at the original fatal label.
2. Save R12, preserve the original stack pointer in R12 and align RSP down to 16 bytes.
3. Copy the complete original RAX status to R8 and load the two exact root pairs.
4. Call the HIA owner at the existing `stop_report_call_site`.
5. Restore the exact original RSP and R12, then enter the unconditional CLI/HLT loop.

The root argument block is 27 bytes. The RAX-to-R8 move explicitly retains all 64 bits. There is no conditional success guard after the call: every return value reaches the same halt loop. Shape refusals are also terminal, although the standard image's fixed root lengths satisfy the component contract.

For admitted roots, HIA publishes the original status at runtime offset 24, sets stopped to one at offset 120, wraps the report counter, reads the unchanged phase at offset 16 and calls the original reporting terminal. It stores the terminal's full result in the separate observation status word. A terminal result never replaces the original fatal status.

The original argument-envelope and restore labels remain fixed so the existing architectural stack analyzer can model the saved R12, alignment loss and exact restoration. The new native caller and its complete call graph must be included in both boot and fault-path analysis.

## Existing physical roots

Both roots are exact existing RW resident ranges. The runtime context remains at `boot_request + 32`, and stop-report state remains at late-state offset 1184, between the original PIC and descriptor observation records. The physical proof requires their original extents, permissions, adjacency and pairwise separation, and excludes all four active stacks.

These roots belong to the bootloader-loaded kernel image before memory admission. A fatal path does not need successful device or extra-memory admission to publish its resident diagnostic words. It still requires exclusive fail-stop execution; the compiler does not establish physical ownership or interrupt-state authority.

## Preserved native inventory

The builder retains all 92 predecessor objects and appends only the new caller. It selects the original stop-report object from the existing kernel-terminal inventory and compares it with a fresh pinned compilation and public-symbol rename. That terminal has no native ABI metadata; no metadata is fabricated.

The production bootcall inventory is explicitly ordered as activation-start, paging-activate and stop-start. The first two documents are preserved exactly. The third has one export and one import. All three metadata documents, all 93 whole native text bodies, their symbol attributes and relocations are bound in both final ELF encodings by the separate versioned runtime observer.

Each standalone component continues to use the unchanged strict single-object contract observer. The runtime adds zero ordinary prelink graphs and makes no native mixed-profile gate claim.

## Authored verification

The new runtime-binding campaign contains 97 rejection controls. They cover predecessor custody, source closure, original-terminal hashes and renaming, actual interrupt-disable and stack-envelope bytes, all root arguments, full-width status transport, complete native caller/provider text and relocation, third-document metadata, exact restoration and unconditional halt, and both roots' physical exclusions.

The existing exception-to-stop guest campaign remains required. Its original checks of all raw fault-record bytes, packed high-half exception status, saved IST frame, callee-saved registers, exact restored RSP/R12, reporter return address, untouched lower IST region and diagnostic output remain in place.

The unchanged 65,536-byte boot policy and independent 16,384-byte fault-stack policy remain mandatory. The latter includes the normalized 176-byte exception-entry debt and actual fatal/native call graph. Neither policy may be enlarged to admit this change. The normal builder and verifier recompute both proofs from the exact candidate image. The new stack proof is mandatory, uses the separate checker and policy, and requires the actual HIA stop-start path to retain reachability of the original reporter. Eight cache readback controls reject missing, changed or substituted boot/fault proofs and missing policy inputs. The separate fault-stack campaign retains its 32 static rejection controls.

The composition campaign also runs against all three production bootcall documents plus its separate validation-only peer. The peer is not part of the production runtime.

New targets are:

```text
make test-native-disk-init-stop-start
make test-disk-init-stop-start-binding
make test-disk-init-fault-stack
```

All retained component, binding, negative-variant, exception, runtime and stack gates remain required. The runtime still contains 21 direct native call boundaries in boot assembly because this migration replaces the existing stop call target rather than adding a second call.
