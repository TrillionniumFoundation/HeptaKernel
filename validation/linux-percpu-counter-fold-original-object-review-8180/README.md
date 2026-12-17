# FOLD original object: independent saved-data review

Status: **PASS within the saved-object and byte-custody scope.** No blocking finding was found. This review confirms the recorded two original compiler invocations and independently checks their complete shared ELF byte value. It does not execute the source, compiler, ELF, linker, model, or runtime.

## Exact original result

The original compiler report is Git blob `4ec60ec656d0102f44db382e27dc6904a61da99c` (102,504 bytes; SHA256 `dafdaf43d520c07e1f1d741600fc0bba13c2d77ee65f6e14f15b5160119018d4`). The parent report is `93ed3c7a28471d4c2e06dfc544947f781cbfae74`; both are preserved unchanged.

The original run is **50045197076**, job **154277306659**, head `7013a7b5340dad62bc5b33ff5caffcc5499d543d`. Its official records show success and all 11 original job steps succeeded. The original observer records exactly two starts of the unchanged 810,457-byte views compiler (SHA256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`), with empty PATH, a 120-second bound each, and exit code zero.

Both original compiler stdout members and the saved object have identity:

- Git blob: `e228854cea6585475f18f3c9af668af2419e8665`
- Bytes: **4,648**
- SHA256: `84b279f74502f6fc32418ac7bd2409e26475b1a750f979aa2215fd0a732746dd`

Both original compiler stderr members are empty.

## Direct whole-object checks

The unchanged generic JavaScript data reader is copied here as `review_saved_elf_bytes.js`, Git blob `16d27c38725a81143db89702a4b507747790c9aa`. It was reused as a byte reader; it imports no project code and starts no process.

The complete canonical base64 transport was decoded, hashed, and inspected. The reader checked the ELF64 little-endian x86-64 relocatable header, all eight section rows and their complete contents, symbol and string tables, exact ABI metadata, zero padding, and the end of the file. It reconstructed all 1,119 non-text bytes and compared the entire 4,648-byte envelope. The 3,529-byte text section remained opaque data.

| ABI field | Checked original value |
| --- | --- |
| Export | native_linux_percpu_counter_fold_snapshot |
| Export text offset / size | 3,448 / 81 bytes |
| Metadata | HIALVW01, 352 bytes |
| Parameters | readbuf / mutbuf, type IDs [6, 7] |
| Result | u32, type ID 3 |
| Effects / contract | 14 / 1 |
| Machine words | 4 |
| Imports / relocations | 0 / 0 |

The metadata and symbol binding match the frozen source `33a2d22c66ee75466e992dd2f8aa278023b9ebe7` and ABI `77bb4ddcdea54d521fa13224f9e5acdbae75ca29`.

## Input and custody checks

All 40 fixed source-catalog files, totaling 1,463,802 bytes, were read whole and hashed independently. The 43-file original toolchain identity table matches the previously independently read original archive. The original report's 123 inputs, 80 saved copies, and 86 object-output files were crossmatched with the parent and preserved complete inner-archive tables. The full declared 258-file logical inventory, totaling 40,522,098 bytes, matched by identity and mode.

All eight original outer invocation records and streams were read whole. The five log exports were reconstructed in their original order: 98 parts and 391,496 base64 characters. The original reports, official source attribution, commands, input identities, streams, output identities, and final summary agree.

The custody layers are explicit:

1. This reviewer directly read the entire ELF byte value, the reports and log exports, the original invocation files, official API records, and the 40 fixed source files.
2. The preserved original recovery processes had already read the complete 55,338,878-byte ZIP and the outer plus four nested archives. This review read their unchanged reports and compared the complete declared identity/mode maps. It did not perform a second full ZIP download.
3. The 18,408,147-byte outer gzip had been completely read as original data, while its new segmented Git persistence remained pending in the preserved checkpoint. The review does not label partial Git transport as complete persistence or rewrite historical parent fields that recorded remote custody as incomplete.
4. The two historical stdout paths share the directly read ELF identity. Their distinct-member provenance is supported by the unchanged original reports and complete archive tables; they were not separately downloaded again.

## Scope

The source is a closed numeric snapshot leaf. This evidence does not qualify actual CPU selection, locks, SMP atomicity, live counter publication, instruction-level semantic equivalence, stack bounds, or runtime integration. Full Linux acceptance remains **HOLD**.

The formal report is `independent-review.json`; `independent-byte-observations.json` carries the full object reconstruction, exact original identities, complete map checks, and explicit provenance limits. Neither original JSON nor object bytes were modified. No compiler, linker, objdump, source model, target entry, provider, guest, or CI was started by this review, and no ref was changed.
