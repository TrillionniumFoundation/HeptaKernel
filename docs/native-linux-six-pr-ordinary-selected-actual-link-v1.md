# Actual six-lane selected ordinary user-mode ELF

The previously fixed six-PR sample and 180-object scoped selection are unchanged: 283 distinct sampled object identities, 180 explicitly selected, 103 held intact. The 180 selected source files were independently fetched from their six frozen remote heads and verified by exact Git blob, SHA-256 and byte count, totaling 1,325,316 source bytes. None of the held objects is present in either new cold object roster.

## Actual machine and link evidence

Two ordinary compiler cold builds reproduce all 180 historical object SHA-256 identities and exact bytes, independently reread after execution. Exact machine size is 1,532,744 bytes per set, including the 11 previously unmeasured object sizes. The actual ELF `.hia.abi` sections independently contain 793 records: 477 exports and 316 imports. Every actual typed signature is consistent with the exact source declaration and selected provider. All 635 actual PLT32 relocations match those import-call records and their selected providers.

Actual GNU ld ordinary `--no-undefined` links succeed in both forward and reverse order, each with 477 dynamic exports, zero unresolved symbols, zero dynamic relocations, zero dynamic dependencies, and a non-executable stack:

- Forward 1,415,096 bytes: `87715c3f9b8c0b2afa2ce24b4e1ef608eeacfd21b93c0fa3cf55491f06df832e`
- Reverse 1,415,096 bytes: `24a1701555fb1e2321e284c01fb80d02c5f42c01e1abf5d6e095c43290865a03`

This is the standard user-mode link of the reviewed ordinary subset, **not** admission by an existing capacity-limited native HIA kernel graph gate, nor a global Linux kernel image or a new default.

## Actual small six-lane smoke and controls

Both images execute a small original-backed numeric display fixture covering copied numeric ticks, meminfo values and disk display units; 192 original C numeric calls (three profiles) and independent format/model checking. Additional direct scalar bit count/scan, BCD, fixed-width caller-owned synthetic byte conversion, supplied load-average arithmetic, numeric mean, log2 and division tests produce a total of 292 positive native calls and six checked refusal/no-write calls across both images. This is a small selected smoke, not full historical corpus replay or actual KUnit/kselftest/LTP.

Three actual removed-provider links (division, FLS, decimal) and an actual duplicate selected LE64 object link each reject with exit 1. A compiled same-symbol wrong decimal provider causes both downstream supplied-number displays to disagree; neither an excluded alternate provider nor actual kernel/device paths were executed.

The observed maximum ordinary build footprint was 7,525,114 bytes, or 8,850,430 including exact staged inputs, under the prior 24,758,692-byte capped plan. Lowest available filesystem bytes were 5,965,565,952, lowest available inodes 124,388. The raw terminal receipt is content-bound, with machine sizes, actual relocation rosters and remote source identities split into verified shards; the separate verifier reconstructs exact terminal bytes and independently checks the retained actual object/link files.

No actual device, network/IPC, ownership, permission/control, kernel deployment, toolchain replacement, boot, or production state is touched. No main change or whole-kernel completion is claimed. The original Linux adoption gate remains HOLD.
