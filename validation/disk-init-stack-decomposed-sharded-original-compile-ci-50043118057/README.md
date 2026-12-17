# Original four-compiler results and complete artifact custody

Run `50043118057`, job `154270138553`, at source commit `af77c9fd405e010ddf72ae9de3154b0a1ff191a7` completed successfully. Its eleven GitHub Actions steps, including the mandatory artifact upload, succeeded. The retained original ordinary and VM compilers each ran exactly twice and each pair produced identical complete ELF objects.

| Profile | Original object bytes | Original Git blob |
|---|---:|---|
| Ordinary outlined anonymous-map source | 41,088 | `0e5993ae6a5dd254ad448033d27950a76d0ffd3e` |
| VM outlined BRK/MLock source | 199,848 | `4791c7bc528da12fed170151207728d41cbafb51` |

Both original objects are committed as raw binary and canonical base64. The independent review checks their complete ELF layout, symbols and metadata. The VM object has seven public exports, eleven imports and nineteen external CALL relocations. Text bytes remain opaque during custody and were not executed.

## Complete original artifact readback

The complete original Actions ZIP is 136,520,273 bytes, SHA256 `274baa40a80f462bdb8d9ccab1ce2887957719500682c5bcd79736317b1d21b7`, artifact `17115971439`. The data-only recovery read all 1,020 regular ZIP members, totaling 209,968,960 uncompressed bytes, to EOF with CRC checks and reread the complete saved ZIP. The original 45,296,098-byte outer gzip and all eighteen nested archives were then checked against their full original manifests.

The 37-member outer archive recovers 987 canonical original files and sixteen explicit same-byte role aliases, totaling 1,003 logical roles. The canonical raw payload including the original parent report is 118,441,042 bytes, within the unchanged 128 MiB limit. Seven workflow files omitted as loose hidden files by the artifact uploader are present with exact original bytes in the nested archives. The complete member inventories and original modes are retained in `full-ZIP-custody.json` and `full-inner-custody.json`.

This commit preserves the complete two object binaries, original reports, log and API responses, and complete custody tables. The complete original ZIP and outer gzip remain in the recovered task data and official artifact; this package does not claim a monolithic Git blob for those complete archives. The original transport descriptor and parent retain their original pre-upload custody flags without rewriting.

## Original execution and boundaries

The original compiler images, all 43 ordinary and 555 VM toolchain files, source ABI, effects, locks, profiles and limits remain unchanged. The earlier three source-model shards and saved-union review remain their own evidence; the earlier failed union parent and old single-process timeout are not reclassified. No original HIA/model, numeric oracle, compiler or kernel object was rerun during artifact recovery.

The root custody report records the initial download timeout, the verified range continuation and a supplementary small-file transport refusal. None is relabelled as a successful original compiler or replay. The final whole-archive recovery succeeded; the retained original release reports were also independently recovered from the earlier complete toolchain archive.

The next dependency is the actual 98-object static link, followed by independent image inspection and the original five-root stack analysis. This package does not establish a runtime stack bound, boot readiness, live memory ownership or full Linux compatibility.
