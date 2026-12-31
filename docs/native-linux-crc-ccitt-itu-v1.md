# CCITT and ITU-T HIA implementation

Status: **HIA source model and original-C reference build qualified**. HIA native compilation and actual original-C/HIA differential execution are the next qualification stage. Full Linux acceptance remains **HOLD**.

The implementation has four exports and 22 basic blocks in an 8,461-byte HIA program. Its SHA256 is `0069422c07adb95d7216551358785a4b65668ecfedd3391d16c1bdbf7733fc07`.

| HIA export | Parameters | Physical words | Blocks |
| --- | --- | ---: | ---: |
| native_linux_crc_ccitt_v1 | data:readbuf, nbytes:u64, raw_crc:u64 | 4 | 8 |
| native_linux_crc_ccitt_byte_v1 | raw_crc:u64, raw_byte:u64 | 2 | 3 |
| native_linux_crc_itu_t_v1 | data:readbuf, nbytes:u64, raw_crc:u64 | 4 | 8 |
| native_linux_crc_itu_t_byte_v1 | raw_crc:u64, raw_byte:u64 | 2 | 3 |

CCITT uses the reflected right-shift recurrence with polynomial 0x8408. ITU-T uses the left-shift recurrence with polynomial 0x1021 and narrows every feedback step to 16 bits. Initial CRC carriers select their low 16 bits; scalar byte carriers select their low 8 bits.

Bulk entries check the complete u64 count against the captured view length before any load. Zero count returns the normalized seed without access. Invalid extents return the complete u64 representation of -22. The authored program has no captured-length policy cap, low-32 count substitution, internal call, or store. Native ABI behavior is verified in the subsequent native campaign.

## Exact Linux source and C ABI

The canonical 43,681-byte source lock now retains **16 complete original files / 25,073 bytes** and **23 exact regions / 6,882 bytes** from Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Four CRC files come from the pinned torvalds/linux material; twelve original type/configuration files retain their existing gregkh/linux source lock and attribution.

Both 256-entry arrays, both bulk definitions, both inline byte definitions, the original unsigned u8/u16/size_t routes, configuration branches and notices are preserved. The generated 10,815-byte translation unit contains those exact selected regions plus ABI wrappers and configuration assertions. It is an isolated LP64 reference translation unit; it does not represent a full kernel preprocessing/build result.

| C export | Actual parameters | Actual result |
| --- | --- | --- |
| oracle_crc_ccitt | u16, const u8 *, size_t | u16 |
| oracle_crc_ccitt_byte | u16, u8 | u16 |
| oracle_crc_itu_t | u16, const u8 *, size_t | u16 |
| oracle_crc_itu_t_byte | u16, u8 | u16 |

The expanded lock embeds the exact 14,530-byte reconstructed initial lock published in recovery commit `52cff6c3cc2d6df9901c4c788975e4ee0095e1fd`. That initial source-only stage covered four files and 14 regions / 5,090 bytes. The earlier inaccessible 12,296-byte lock has not been recovered. The first source campaign and its frozen inputs remain unchanged.

## First actual HIA source campaign

[Actions run 52854919687](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52854919687), attempt 1, used isolated commit `8850893fec57feaaeb27ea5b08672eb49c2de528`. The author and source test each ran once.

| Observation | Actual result |
| --- | ---: |
| Author elapsed seconds | 0.064272720 |
| Source test elapsed seconds | 11.137893271 |
| Bulk / scalar-byte source-VM calls | 8,842 / 9,570 |
| Total source-VM calls and returns | 18,412 |
| Extent refusals / empty calls | 168 / 112 |
| Bytes loaded | 104,284 |
| Stores / internal calls | 0 / 0 |
| C/HIA compilers, original-C/native-HIA/guest calls | 0 |

Six completed groups cover both complete tables, low CRC bytes with five high-byte values, full u64 carriers, exact access traces and owner canaries, full-width refusal, an 8,193-byte retained owner with four-part continuation, scalar/bulk composition, and exact metadata types. The VM recorded 1,173,516 block visits and 13,387,902 instructions. These are interpreter observations.

Its unchanged evidence is in `validation/native-linux-crc-ccitt-itu-v1-source-20261230/`: a 53-part, 160,028-byte capsule with 21 files / 116,208 logical bytes, the original log and both historical/final readers.

## First original-C reference campaign

[Actions run 52864220724](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52864220724), job `163653188385`, attempt 1, completed successfully at commit `7ad63ecbec9696e202486a172730a24e2458b36c`. A dedicated first-creation branch retained the source baseline and contained one active workflow.

Before testing, the controller froze **66 files / 530,289 bytes**, checked the actual recursive source closure in the checkout, then copied the exact inputs into a fresh isolated workspace. Each phase ran once.

| Phase | Actual observation | Elapsed seconds |
| --- | --- | ---: |
| Full-checkout closure discovery | 66 exact inputs | 0.315059635 |
| Provenance suite | 17 passed, zero failures/errors/skips | 0.516386972 |
| Original-C reference build | 2 compilations, 7 compiler-driver processes | 1.116878359 |
| Independent saved-file verifier | 1 file-only verification | 0.515808918 |

The build also performed its own single internal file verification. The seven driver commands were one GCC version query, four helper-location queries, and two compilations. Raw streams, argv, controlled environment, PID, terminal state, monotonic durations and audit observations are retained.

Both independent outputs are **13,840 bytes** and byte-identical:

`4688028c4bc9bcd0b1aa4495a75b9508e6ce847dfff00e1b298e3b1aa48a34c7`

The ELF gate found exactly four dynamic function exports, no undefined imports and no DT_NEEDED libraries. Both original tables retain all 512 literal bytes in .rodata and a read-only PT_LOAD with flags 4. Source linkage remains external const; the isolation build recorded the actual local ELF binding after hidden-visibility compilation.

| Original table | Address in each library | Bytes | Literal SHA256 |
| --- | ---: | ---: | --- |
| crc_ccitt_table | 8,704 | 512 | 638dbc5f735cced09b3d0d767a72a8800baeb1b3bb399a514af61b3ea7be8a01 |
| crc_itu_t_table | 8,192 | 512 | ea5f177f22d32b7e80c132b498ee4b92882484f891f43f1897075f28bb3da4d9 |

This C-reference campaign made zero original-C target calls, HIA target calls, HIA compilations, source-VM calls, target-library loads and guest executions. The true C return declarations are now compiled and checked; their runtime comparison with HIA remains a separate stage.

## Complete C evidence and independent readback

`validation/native-linux-crc-ccitt-itu-v1-c-reference-20261230/` retains the original job log, **722-part / 2,217,774-byte** capsule, exact preparation history, final reader and earlier reader history. The capsule contains **176 regular files / 1,630,608 logical bytes**, including both complete ELFs, generated C, 66 input copies in each workspace/build snapshot, all dependency files, seven compiler-driver stream pairs, worker reports, controller, workflow and input manifest.

Capsule SHA256: `1838bbd9a170669659a680502d5f625893cb219720adaa1de92cf83eabab0a89`.

The final r5 reader independently checks transport and file identities, exact counters and commands, source/region bindings, actual ELF sections and load mappings, dynamic pointers, executable wrapper mappings, GNU/SYSV symbol lookup and both original tables. File/VA arithmetic is exact, and section/name structure is checked. Python, GCC and helper binary identities are retained as external runner-tool observations; their complete system binaries are not embedded.

The first r3 reader stopped at a GitHub log-segment BOM before part 491. The raw log is preserved. R4 admitted a single line-initial BOM and passed on the same log; R5 added the reviewed exact-offset and string/section-name checks and passed on the same log. Neither reader improvement reran the CI, C build, provenance suite or source VM.

The Actions artifact is `18287842650` (1,072,098 bytes; API-reported ZIP digest `569845d97b64edb10f8839306bef11165d0fd678b2f09cba45972d83bc7b191d`). Capsule bytes and all members were independently verified; the ZIP itself was not unpacked in this publication path.

## Next qualification

The next stage is actual HIA native compilation, stack proofs and original-C differential execution for all four exports, followed by deliberately wrong implementations, saved-observation controls and the public Make entry. Production defaults remain at 102 objects; the README retains 22 native component rows and the coverage ledger retains 288 checkpoints. This reference-build publication does not advance those native coverage counters.
