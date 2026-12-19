# Nine original compilation pairs: complete saved data

## Observed outcome

The single original invocation of the reviewed driver `95b3c3efb37ada6849afcfa6caca84e9172f755f` completed all nine fixed source pairs: **nine observer invocations and eighteen compiler calls**, with exit code 0 and empty complete stderr for every observer and compiler. The original outer tool call yielded as `8fabd2` / session `68002` and completed as `51c18d` with exit code 0.

The controller recorded 3.8051341109967325 seconds. It retained and reread all **108 pair originals / 9,328,988 bytes**. Independent saved-data review then reconstructed the complete ELF structure and joined the original source, specifications, command receipts, whole output bytes, reports, and outer terminal.

The actual output table is `actual-output-identities.json` (Git `3048d8cf6c03fa19575f60bb1dedd97a39c1383e`). A single set contains **476,296 object bytes** and **470,438 .text bytes**. Both complete outputs of each pair are equal.

| Module | Object bytes | .text bytes | Complete object SHA-256 |
|---|---:|---:|---|
| dispatch_compose | 66248 | 65599 | `9444c830e48e076a622bdcbd810b785971d7a57b2ed89ebf6f38d47cfbd13f98` |
| dispatch_failstop | 69192 | 68541 | `954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff` |
| frame_content | 73656 | 73008 | `034b3bcb80f2033629b913987b9433f1a9bdb1d6b691b38bdd8485c58959f803` |
| idle_compensation | 7808 | 7158 | `9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627` |
| reserved_compensation | 12280 | 11626 | `2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5` |
| restore_select | 72256 | 71602 | `4c91ae4ebe35c2ee13db707411412c22de08460823e2caf24cd7dcb2a663d64b` |
| rollback_compose | 33224 | 32570 | `8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a` |
| stack_bounded_dispatch | 73120 | 72470 | `8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469` |
| terminal_dispatch | 68512 | 67864 | `87a82c6a05d293be30f5d97e506042da8336a28cf2e9c614cdb75c523756e385` |

## Fixed source and compiler provenance

All nine source files are the staged candidates at commit `2079ec1e15bcb634c6c3a569e22a577464dacace`, under `validation/ready-selector-next-nine-source-8180/candidates/src/`. Their complete identities are fixed by authored candidate manifest `6f465bd24303b1810e411f3917b417cd0e8539a8`. The total source extent is 554,172 bytes, and each module declares the single public export `f0`.

The fixed plan is `e9fcd0e3505d9695e77fcb419fa55caf3f564cad`. The unchanged per-pair observer is `1d7643b0031e3201acf72a01cdaa7f955f489da5`, 16,211 bytes. The selected compiler is the 844,026-byte original `compiler-build-01/output-1`, SHA-256 `970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4`. It was recovered as data from the previously published complete compiler archive.

`read-data-inputs.py`, its original data result and complete streams, and all fixed restoration inputs are preserved. The original restoration receipt records 34 prior archive members / 4,057,718 bytes verified and zero compiler calls. The later compiler campaign uses the restored compiler for these eighteen new calls. Historical compilation or native runs were not replayed by this data preservation work.

Both `compile-once.py` and `compile-once-v2.py` are retained because both were present in the frozen original directory. The actual original execution binds only `compile-once-v2.py` / `95b3c3ef...`. The earlier source draft is preserved as source history.

## Original receipts

`original-execution.json`, Git `7de0a8956adbb063e8bd65fcde3d79c74f4c18f3`, preserves the exact launch command, the yielded and final outer tool records, the complete plan/driver bindings, and the identities of all three outer files. The final original campaign report is `f449e73160bef2534e1fdb025e6e75f2cace8a4c`; the complete stdout is `a991ca7edc6545b36a8232ef7fbeaa5df8e86e8d`; stderr is the empty byte sequence.

Readable copies of all nine specs, all nine pair reports, and the complete per-observer stdout/stderr are published beside the outer receipts. The full pair directories, including both complete object files and all compiler streams and input copies, are present in the archive.

## Complete frozen-directory custody

The new archival method `archive_completed_nine.py` ran once as a pure data operation. Its original terminal `70895b` completed with exit code 0 and empty stderr. It invoked no saved producer, compiler, object, native fixture, guest, or old archiver.

The archive contains **all 138 regular files / 11,948,578 bytes** from the frozen compilation root. This includes the 108 pair originals, complete source-tree input files, restoration data and methods, both driver source versions, plan, start record, complete outer files, and the original tool receipt. Every archived member was compared with its complete original bytes. The full root inventory, every original byte sequence, and every original file mode were reread unchanged.

`custody/archive-manifest.json` is Git `aea4dd7cd24c15e39ddf8b2427b55eecf372271e` and lists every member and all sixteen Base64 parts. Tar members have data mode 0600; original modes are separately recorded.

- Complete gzip: **2,981,615 bytes**
- SHA-256: `b9be1ed876652638cda4b1281c591dcb8e0e7ca46088bb00cccbdfb25dcd163c`
- Content Git identity: `c3f6ba9b2843611e750da3eab4d579a3630dae30`
- Retained transport: **sixteen complete Base64 parts**, fully reconstructed and compared with the original gzip

The archive's Git identity and each object's Git identity describe their complete content. They do not assert that a standalone raw binary Git blob was uploaded; the complete binary bytes are retained inside the archive parts.

## Qualification

The independent peer is under `validation/ready-selector-next-nine-module-pairs-peer-8180/`. Its original read-only terminal `17312b` completed with exit code 0 and empty stderr. The result `5e3f0a20bf0dd3c576ff817a870c9be6fb6e421a` checks 132 complete files / 10,853,596 bytes and all nine original pairs.

Every object matches the exact seven-section, three-symbol x86-64 ET_REL layout, exports only `f0`, has no undefined symbols or relocation records, and contains an empty nonexecutable `.note.GNU-stack` marker. All nontext bytes, including headers, symbol/string tables, and zero padding, were reconstructed. Complete text was hashed and compared within each pair.

The scope is original compilation and saved-data validation. Loaded permissions, machine-instruction semantics, scheduling behavior, new static stack bounds, guest execution, and whole-kernel parity remain separate qualifications. No generated object was loaded or entered during this preservation or peer work. This packet makes no source promotion, production pin update, or Git ref change.
