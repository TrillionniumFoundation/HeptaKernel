# Native HIA device preparation: component checkpoint

This checkpoint publishes the four exact component source files compiled and executed from source base `d420f7ae9447ef69dd580af6b6b69ca96d3f6b32`. The complete stage, native-build and host reports are retained losslessly in `component-evidence.json` as gzip/base64 records with independent compressed and original SHA-256 identities.

## Verified behavior

`native_disk_init_device_prepare` takes one 512-byte mutable runtime view and one disjoint 256-byte mutable device view. Both lengths are checked before access. Success clears the complete device view, writes runtime readiness to one and phase to three, and advances the snapshot-attempt counter with unsigned 64-bit wrap. The other 488 runtime bytes are preserved. Invalid lengths return the full-width `-22` value without mutating either view.

The existing released disjoint compiler produced one native object, one ABI record and no external relocations. The focused host campaign executed 429 native calls: 418 successes and 11 shape refusals. It compared 329,472 complete-root bytes and 54,912 guard bytes, including individual checks of all 256 device bytes, counter boundaries and reuse of existing roots. The native stack measurement is 2,312 bytes; including one external CALL return gives 2,320 bytes, and the unchanged three-times-plus-4,096 policy requires 11,056 bytes in the standalone component.

## Scope

The report establishes ordinary native component behavior. Production assembly transport, the fixed device memory reservation, complete image stack proofs and guest execution are separate integration gates. No guest or privileged operation was executed by this host campaign. Full runtime qualification is false at this checkpoint; complete Linux acceptance remains HOLD.

The exact validation receipt includes terminal process records, compiler identities, source identities and original remote artifact paths. Raw native artifacts, seeds and traces remain at those paths. Root independently verified all four source blobs, the receipt, and the losslessly decoded report identities before publication. Earlier qualified runtime evidence remains in the parent tree.
