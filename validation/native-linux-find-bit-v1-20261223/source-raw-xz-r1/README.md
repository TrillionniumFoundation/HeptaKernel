# Linux find-bit SOURCE20: complete original-stream archive

All six original observation streams from the [20-control source campaign](../source-r1/README.md) are preserved without parsing or rewriting their JSONL records. The archive contains 61,206,379 original bytes and 23,606 newline records in six XZ objects totaling 704,620 bytes.

| Original file | Original bytes | Records | XZ bytes |
| --- | ---: | ---: | ---: |
| corpus.jsonl | 30,826,514 | 12,028 | 418,952 |
| goldens.jsonl | 2,144,880 | 1,024 | 24,896 |
| properties.jsonl | 27,551,054 | 10,244 | 247,920 |
| mutants.jsonl | 380,008 | 42 | 6,896 |
| parser-refusals.jsonl | 7,660 | 32 | 2,560 |
| python-observer-pin-refusals.jsonl | 296,263 | 236 | 3,396 |

## Verification

The [manifest](manifest.json) binds each original SHA256, computed Git identity, byte count and record count to its complete archived bytes and actual Git object. The producer used XZ with CRC64 and preset 6, decompressed every archive completely, and compared the resulting SHA256, byte count, newline count and final newline with the original stream. All source versions were unchanged before and after that operation.

The [root review](root-final-review.json) records 137 checks of the actual process, original file captures, archive identities, public inventory and Git creation. Root read all 15 binary pages and compared the six complete original base64 create requests with those bytes. Root also verified 15 original text files totaling 79,117 bytes and three private evidence containers totaling 2,283,761 bytes. The collector's [92 checks](capture-checks.json) and the earlier 16 static checks are separate counts.

The root execution environment was unavailable, so independent root decompression was not performed. The full decompression claim is supported by the actual successful producer result and its reviewed driver. Binary verification used the complete original H byte captures and Git create acknowledgements; no archive was fetched through a UTF-8 endpoint.

The [private retention index](private-retention-index.json) identifies complete operational originals by opaque identifiers and exact hashes. Original process requests, physical locations and complete tool response bodies remain private. One failed root page read and the collector's corrected status-field omission are retained as reader diagnostics; the producer was not rerun.

## Using the archive

Use a standard XZ decompressor on each `.jsonl.xz` file, then compare the decompressed byte count and SHA256 with `manifest.json`. Preserve the original bytes when handling wide JSON integers. The archive does not require JSON parsing for restoration.

## Scope

This checkpoint closes original-stream retention for SOURCE20. It makes zero new compiler, decoder, project-test, native-call or guest executions and preserves all 41 tested source files. Native build, ABI/stack qualification, host behavior and shared bitmap/cpumask integration remain open. The 659 source-family, 422 syscall and 17 gate states, and both completion flags, are unchanged.
