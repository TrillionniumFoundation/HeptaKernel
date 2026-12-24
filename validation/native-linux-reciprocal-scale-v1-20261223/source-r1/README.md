# Linux reciprocal_scale: actual SOURCE20 qualification

The one reviewed source request completed successfully in job `1a2a839f096-d253-1cb3b`. All 20 original methods passed, with no failures or errors. The complete 26-file source tuple matched before and after execution, and the restricted source auditor observed five project modules. This is source interpretation and model qualification. No compiler, decoder, gate, native library load, native call or guest execution occurred.

## Fixed operation and ABI

The pinned Linux definition is `reciprocal_scale(u32 val, u32 ep_ro)` in the complete `include/linux/math.h` at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The HIA entry `native_linux_reciprocal_scale_v1` accepts two exact raw u64 carriers, normalizes both to low32, forms their product and returns its high32 in a u64 carrier. The maximum result is 4,294,967,294. A normalized endpoint of zero returns zero; a positive endpoint gives a result strictly below that endpoint.

The closed object declares one export, two scalar register words, result code 1, trap effect mask 8 and ordinary metadata agreement 1. Expected metadata is 352 bytes. The frozen HIA has one function, one block, seven instructions and eight function-wide SSA definitions. There are no buffers, state or imports. Native object properties remain unmeasured for this leaf.

## Actual source evidence

The six original streams report:

| Stream | Original rows | Original bytes | Transfer state |
|---|---:|---:|---|
| Corpus | 8,097 | 4,623,336 | Full transfer pending |
| Literal goldens | 64 | 32,044 | Complete original bytes retained |
| Properties | 10,102 | 5,245,478 | Full transfer pending |
| Numeric mutants | 25 | 19,679 | Complete original bytes retained |
| Parser refusals | 32 | 8,566 | Complete original bytes retained |
| Call events | 36,522 | 6,337,616 | Full transfer pending |

The original interpreter counters are 18,261 calls and 18,255 returns. The difference of six is preserved: four canonical fuel refusals and two deliberately invalid checked-shift calls. The canonical program recorded 18,234 attempts and 18,230 returns; its maximum completed call cost is seven instructions. The counters have not been reset or normalized. Corpus rows, property rows, literal facts and interpreter calls are distinct counts.

The collector read the complete original outer and inner reports, all 20 individually named successful test lines, the 64 original literal observations, all 25 distinguishing numeric mutants and all 32 parser refusals. The `non-ascii` parser witness retains its original `UnicodeDecodeError`, a subclass of `ValueError`; the collector's initial exact-class assumption is preserved as a reader diagnostic.

The original authoritative process result is exit 0 with complete stdout 336 bytes and stderr 0 bytes. Inner stdout is 82 bytes and inner stderr is 3,211 bytes. The request omitted stdin and CPU quota. The actual job directory contains 12 durable files and no `stdin.bin`; the missing-file response and directory listing are retained. No empty stdin file or default-input behavior has been invented.

## Original bytes and public projection

Private packet `0bc9410f915ca1df661cdfd2fae90ae2ab8f365e` retains 21 full original files, 236,769 bytes and 22 fixed-version pages. Complete original capture records are `3dc6dcca65a4c974d05e91ce97433deb63caafd6`, and complete Git create/full-read receipts are `d5127e0bdafb95c7f1a3abac9ab6ba53654aed9b`. The actual read-only reconciliation has 55 passing checks.

Public reports replace only the literal operator-home token with `<REDACTED_HOME>`. Original integer text, counters, hashes, field names and every other character in those report projections are preserved without JSON parsing or reserialization. Projected text has its own bytes and Git identity. For example, projected source stdout is 338 bytes while the original process stdout is 336 bytes. Original report hashes continue to identify the private original bytes, not the public projection.

`source-command-records.json` is explicitly a public evidence projection, containing the original authority response and projected durable text. It is not the original private MCP envelope. `original-object-index.json` maps public files to original objects and complete private captures. The full lexical inverse proof is private object `3d9262c194b2ff8dcde04f925cc6dedbff9a3ecf`.

The three pending large streams total 16,206,430 bytes. Their full file SHA256, mode and version were measured and match the producer report. Their complete content has not been transferred or archived, and their reported Git hashes are not claims of actual blob creation. See `raw-pending.json`.

## Source history and remaining work

Thirteen paths are new; thirteen existing data paths are retained byte for byte. The unchanged source document and ABI candidate-stage language are historical members of the tested tuple. This directory records the subsequent actual SOURCE20 result without rewriting those 26 input files. The earlier nine-versus-eight SSA metadata correction and complete source inverses are retained separately.

An independent ordinary-native adapter is being prepared for the same 8,097 raw pairs, labels and duplicates, with offset 0 and no buffer roots. That candidate has not run. SOURCE20 results do not establish adapter, machine, default-runtime or whole-Linux qualification. No shared runner, existing component, family status, syscall status or integration gate is promoted by these source-only records.
