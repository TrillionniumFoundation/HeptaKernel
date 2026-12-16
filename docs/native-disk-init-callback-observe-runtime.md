# HIA callback observations in runtime90

The default disk runtime now calls the existing ordinary
`native_disk_init_callback_observe` export after the architectural syscall
capture has entered its callback. The five assembly publications for the
captured-frame slot, runtime frame, runtime RSP, wrapped callback count and
phase 12 move into the original HIA owner. The architectural capture and
callback's six saved registers and eight-byte alignment adjustment remain the
entry mechanism.

This is one added native object. The builder preserves all 89 predecessor
object files and their digests, retains the complete predecessor receipt, and
adds the observer as a closed one-object ordinary graph. Its one ABI record
and zero external relocations pass the existing native prelink admission with
capacity 24. Both final ELF encodings are checked against the complete original
observer text; the original objects are reread after linking.

## Actual caller contract

The callback supplies its original incoming RDI frame scalar in R8 and its
pre-call RSP scalar in R9. It passes the existing 512-byte runtime root and
eight-byte captured-frame slot as exact mutable views. The roots remain
separate, writable, non-executable resident storage and exclude all four
active stacks. The frame and RSP are recorded as full-width scalar observations;
the ordinary component does not dereference or independently validate them.

The linked transport checker binds the complete save/alignment prefix, all
30 argument bytes, the direct observer call and the full-width nonzero-status
branch to `fatal_status`. The successful path immediately reaches the original
frame-bridge argument site. Normal completion, exit publication and exception
handling retain their existing owners.

The syscall-stack proof is mandatory at both build and verification. It
derives the original 160-byte captured frame, the 224-byte callback checkpoint,
and the two observer scalar values from the actual capture and callback
instructions. It includes the observer, original frame bridge, HIA exit
publisher and same-stack refusal path. Three times the measured maximum plus
4096 bytes must fit the unchanged 262144-byte reservation. All selected modes
are explicit: HIA callback observations, HIA terminal-exit publication and
the existing HIA fault publisher. See
[the syscall-stack proof](native-disk-init-syscall-exit-stack.md).

## Focused qualification

`test-disk-init-callback-observe-transport` copies the production callback
prefix verbatim into a normal host fixture and links the original HIA object.
It stops before the privileged frame bridge. Twelve full-width frame values,
four callback-count boundaries and two same-allocation entries per case give
96 real native entries. Expected RSP is measured independently before the
callback call. Every runtime and slot byte and all adjacent guard bytes are
compared after every call, including counter wrap and repeated publication.
Only live allocated memory is used.

`test-disk-init-callback-observe-binding` checks the actual complete runtime,
unchanged predecessor custody and the mandatory stack receipt. Its 44 authored static rejection controls cover source-receipt custody,
both images' transport, complete native text and ABI metadata, symbol
boundaries, root extents, stack separation and memory permissions. ABI
metadata is located by the sealed native object order so later appended
objects cannot change the predecessor's binding. Modified images are never
executed.

The v2 syscall-exit proof requires 57 authored static rejection controls with
the same explicit HIA callback and exit modes. Existing current-runtime
tests expect 90 native objects; historical layer tests select the preserved
89-, 88- and 87-object receipts and retain their original counts. All three
new campaigns require fresh execution receipts before any runtime claim.

These host and binding checks are separate from the existing QEMU process,
runtime, memory and descriptor campaigns. A built image or passing host fixture
does not by itself qualify privileged execution, normal architectural user
return, SMP or full Linux compatibility. The complete HIA rewrite remains open.
