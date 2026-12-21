# Callback dispatch: adapter and stack-proof preparation

This package preserves the completed development preparation for a native HIA callback-dispatch successor to [runtime100](https://github.com/TrillionniumFoundation/HeptaKernel/commit/64950595c9b3a13697d6dde5d1b70a4cd0bf7665). The published default remains the qualified 100-object image. These draft sources have not yet qualified a 101-object image.

## Completed work

The deterministic author derives the new callback adapter from the exact runtime100 assembly. Generation, author readback, both assembly invocations and both disassemblies passed. The derived adapter retains 25 assembly CALL sites. It transports six full-width argument words, preserves the complete bridge result, compares the canonical terminal action at 64 bits, and retains the captured-frame reload and saved-register epilogue.

The extended exit checker preserves the existing mode by default and requires explicit HIA dispatch selection for the new mode. The new normal-return checker covers the callback epilogue and RET boundary. On the original runtime100 image, all **37** retained top-level stack/binding projections compare equal, including complete object/text bindings and reachable-function analysis. The maximum remains 55,984 bytes, requiring 172,048 bytes within the original 262,144-byte reservation. The new mode rejects that historical image because it has no uniquely bound dispatcher object.

## Complete archive

`complete-preparation.tar.xz` contains 578 members and a complete `member-manifest.json`. Each member was read back and compared after compression. `delivery-receipt.json` records the exact compressed archive identity and the successful packaging process.

The archive includes the copied development workspace and its 538 preserved runtime100 inputs, original checker source, adapter assembly objects and disassemblies, complete legacy proof outputs, preparation drivers, process outcomes, the first failed harness expectation, the corrected R2 result, and the caption correction. The stack R1 and R2 development sources are identical; only the harness expectation changed. The original report always listed 37 fields.

The archive's main directories are `workspace/`, `original-source/`, `transport/`, `stack-r1/`, `stack-r2/`, `drivers/`, and `process-status/`. Extraction is ordinary `tar -xJf complete-preparation.tar.xz`. The separately developed CI101 drafts are outside this package. Historical runtime100 linked images/native-object build trees and external compiler binaries remain bound by identity and are not bundled here.

## Qualification still required

A complete successor build must preserve all 100 ordered native objects, append the dispatcher while sharing the original finish provider, authenticate its source/compiler/ABI chain, bind both final ELF images and physical arguments, and run the new exit and normal-return proofs on those actual images. Independent normal-function guest execution and current CI consumer validation must then establish their own results.

This preparation adds zero native runtime builds and zero guest executions. It leaves the original stack capacities and margins unchanged. Full Linux acceptance remains HOLD.
