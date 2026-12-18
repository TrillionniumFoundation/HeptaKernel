# PMM bitmap-weight: four remaining offline links

## Actual result

The single approved recovery invocation completed with status `FOUR_REMAINING_LINKS_AND_REUSED_FIRST_IMAGE_BYTES_PASS`. It ran exactly four original GNU ld commands, each once and each with exit code 0 and empty stdout/stderr. The original hw link was not replayed. Its already-saved image was re-admitted by the repaired byte gate. There were five ld invocations across the two attempts in total.

The recovery observer's original terminal is session 29442 / chunk 4d58c8 / exit 0; its elapsed time was 1.738071 seconds. Data preparation was a distinct zero-subject invocation, session 41875 / chunk 1280ff / exit 0. The exact request is 9bbc959bdf9fefc43c06de669f1257d6d306c837; immutable source ready is 8812fbf0e2e99b1c8124d8fde557a07bb55c5fc5.

| Variant | Origin | Original image Git identity | Relocations |
| --- | --- | --- | ---: |
| hw | Saved first attempt, no replay | 90a28f52d58f9b6ca2801d1e43943230702b5c24 | 499 |
| free-stale | One new ld | c6da9a68f5e6cd4d18bb920c0ea049948d9737c1 | 500 |
| reserved-missing | One new ld | d4c5744613bd852bc0dd7d04c6b2a5f54f94efcb | 500 |
| tail-dirty | One new ld | 884020262dcb6a3cee2ed82a66c659ff2600f2a6 | 500 |
| noop | One new ld | fc91caaa9a0874fd81b77971659cd7be4cf96905 | 493 |

The complete original report is `report.json` (65fb19f2834303bced6d75d7db58d0fae4242e03); `outer/recovery-execution.json` preserves the actual launch and terminal (743a9a2cfb1fa835dfb242392bc37d7b57454869). Every command's start, launched, result, stdout and stderr is published byte-for-byte under `original-files/output/commands/`. Maps and the five byte bindings are also original files, not summaries.

## Narrow recovery and preserved failure

The first observer failed after its only ld command returned 0 because the expected named-symbol Counter omitted one linker-generated LOCAL/FILE/ABS symbol. The fixed inputs require exactly one boot-object basename marker with info 4, other 0, section 65521, value 0 and size 0. The recovery adds precisely that tuple while retaining every original symbol comparison. It does not filter arbitrary FILE symbols.

The complete first failure report remains 7d509933e64169a45f60fa19fb4ec0a31c74347c; its original terminal and 105 original files remain in the earlier packet a0742d5b8a1a13122170bee6af65e01b6bde2669. The original transport manifest is 163d6330d15d5b47e11cf60fc242329960e79775. All 66 files of the first task were compared again and were unchanged. The repaired recovery used a new independent directory and executed only the four previously unstarted commands.

## Complete durable transport

`original-transport.json` identifies all 18 exact B64 part blobs. Concatenate their complete contents in part-number order, without separators, to reconstruct the canonical B64 stream (one final LF). Decode that stream to the original gzip, then use the complete member manifest to recover the 92 files with original names, modes and bytes. The gzip has 6,837,067 bytes and SHA256 77edf37c2151f9e94fc975e400d3a8342a1a507a12093b245726b9eb06f68332. The member payload totals 22,663,928 bytes. All CRC, TAR and whole-member byte checks passed.

The whole gzip and whole B64 Git identities recorded in the transport are measured identities. The actual durable remote representation consists of the 18 fully read-back Git part blobs. The four new ELF images are additionally saved as raw Git blobs with canonical B64 companions. The whole original recovery report and all direct command streams/receipts have their own readable Git blobs.

The pure data sealer preserved the old files and all new originals. After its receipt, the four dedicated roots, all retained transports and the pinned Python binary occupied 104,327,522 bytes across 236 files, below the unchanged 134,217,728-byte limit. The source and first failure archives remain present. Git-only delivery metadata is separate from that observed execution-directory inventory; it was not silently charged as though physically present during execution.

A convenience decoder initially rejected the entire 9 MB B64 string with a JavaScript RegExp stack-limit error. Exact remote parts were then decoded in bounded canonical chunks and the whole resulting gzip identities matched. The failed convenience attempt is retained in `custody-observations.json`; it changed no original bytes and caused no subject replay.

## Independent saved-byte review

The separate reviewer completed all five images from the saved original inputs: 2,492 relocation equations, every patched allocated span, exact static symbol-table schema, metadata concatenation, two LOAD ranges and permissions, entry/script boundaries, exact FILE markers, all 55 fixed input roles, original 66-file inventory, recovery 92-file inventory and the execution receipts. Its ready is e94f68f6e3ebec6f9d3d01cc2039cd8326be8b2a, summary a2036210ced27813e625d3cac24601bab04aa107; ROOT publishes that separate six-file packet. The reviewer retained its first data-reader schema failure before the narrow correction and successful data-only rerun. It executed no observer or subject.

## Qualification boundary

The four typed variants contain the five unchanged typed objects, 11 unique exports, 6 imports, 7 external CALL relocations and 5,600 complete metadata bytes; noop has no typed metadata. The maps are retained in full but are not semantically parsed. Semantic output verification comes from the ELF records and the independent layouts.

This result proves the fixed offline links and saved-byte relations only. Compiler, assembler, objcopy, objdump, Analyzer, native image and guest invocation counts in this recovery are all zero. Runtime activation, kernel stack, IRQ and SMP qualification remain unproved. Neither the original failure nor the source-only readiness records were rewritten as successful execution evidence.
