# Mapping journals: strict single-stream XZ source change

The final functional candidate is `a6fb6989aa25642308804f32f65bb5c62a1c9ab3`, based on the intermediate `31c94f23661ed4eeb429f4ea6900466ef2781f1c` and the exact original `aeae4fc530d733e8a3f6ece377deafe10413c880`. The intermediate was rejected by source review for a strict-EOF gap and was never executed by this author.

Only two functional paths change relative to aeae:

- `tests/test_default_task_workspace_mapping.py`: 60,209 B, SHA-256 `90673113922dde95687ef94dc460e4bd76de8aa25eae4d25c715cfd90cf35801`, blob `7aadd3fccf573a74e3009a611f040de610f7446a`.
- `docs/native-default-task-workspace-mapping-host.md`: 26,446 B, SHA-256 `13a83a336b1745a8d2440b703430d8a5f68670f620493de9120840264242af88`, blob `616244b95618a30db21303f042f03c8402563a75`.

The repository compare reports exactly those two modifications, two commits ahead and zero behind. Original HIA, ABI, models, provider objects, build support and workflow paths are unchanged.

## Exact function reconstruction

The first stage has thirteen ordered text substitutions: import, four journal names, four writer constructors and four reader constructors. The second stage inserts the complete 912-byte `verify_xz_stream` helper and adds two precise replay identity/verification points. Forward reconstruction produces every byte of the final 60,209-byte host; the exact inverse restores the original 58,906-byte host.

The complete original, intermediate and final `execute`/`replay` regions are included in their reconstruction files. Their unchanged JSON construction, serialization/newlines, actual bytes, guards, addresses, dormant observations, call/return boundaries, lifetime handling, comparisons and counters are not replaced by summaries.

All 33 other original top-level regions remain byte-identical. Of the earlier twenty-two exact inherited R3 helper regions, twenty remain exact and `execute`/`replay` are explicitly changed. The new strict verifier is additional; it is not counted as a preserved original helper.

## Complete streaming contract

All four actual streams become `roots.jsonl.xz`, `attempts.jsonl.xz`, `returns.jsonl.xz` and `retirements.jsonl.xz`. Writers use standard-library `lzma.open`, explicit `FORMAT_XZ` and preset 3. Roots retain their original `wb` mode; the other streams retain exclusive `xb`. The model inventory remains uncompressed JSONL.

After the write context managers close and before the replay JSON readers open, each file is fully checked with one `LZMADecompressor`. The verifier reads at most 65,536 physical bytes at once, decompresses at most 65,536 output bytes per call and respects `needs_input`; retained decoder input is drained using empty input. The decoder memory limit is 64 MiB. Decoded verification chunks are discarded, not stored or re-encoded.

Acceptance requires an actual end marker, no `unused_data`, immediate physical EOF, and a complete compressed byte count equal to the previously bound file identity. This rejects a second member, any suffix bytes, truncation and a missing end marker. Complete file identities are compared before and after this pass and against the execution receipt. The existing logical EOF check then still covers all four decoded journals and the model inventory; all encoded file identities are rebound again after complete replay.

The source-only peer found that ordinary `lzma.open` can ignore non-XZ suffix data after a valid member. The strict pass closes this gap; a hash is not substituted for complete physical consumption. No malformed-data probe was executed.

A per-row inherited `flush()` does not finalize a separate XZ stream or promise crash durability. Normal context-manager exception handling closes writers. Abrupt interruption retains the original incomplete artifacts and unknown completion, never a successful replay or inferred subject count.

## Unchanged graph and full inventory

The whole 73,415-byte behavior workflow remains blob `ff75c5ff83cad129e7a2fe0f62fc083bd909d964`. It has no hardcoded journal paths and uploads the complete directory. All six original static blocks were separately rehashed as complete regions and remain exact.

All 28 object compiles, six original gates, six whole objects, eleven exports and 5,312 metadata bytes remain required. Capacity 65,536, factor 3, headroom 4,096, CALL debt 8 and original gate capacity24 are unchanged. All six actual object pins remain exact.

The complete 7,940 rows, 528 reuse requirements, 23,292 allocation IDs, 7,748 lifetimes and 48 dormant retirements remain. Before/after argument payload still totals 8,216,693,324 logical bytes, plus all guards and dormant bytes. No root or journal is reduced to hash-only storage. No compression ratio, resulting XZ size or runtime is predicted.

## Evidence and execution scope

The JSON report contains full file and region identities, both transformation stages, the new helper's complete source, static-block identities, exact Git delta and complete readback. The two reconstruction files contain every old/new function byte, not selected excerpts.

The fixed CPython v3.12.3 [lzma.py](https://github.com/python/cpython/blob/v3.12.3/Lib/lzma.py) and [_compression.py](https://github.com/python/cpython/blob/v3.12.3/Lib/_compression.py) were read as primary API sources. Their exact complete identities are in the report. They are API references, not a claim about the final runner's actual Python identity.

This author ran zero Python parses/imports, model campaigns, compression/decompression calls, compilers, gates, subjects, providers, physical operations or guests. No ref moved. Root runs only the full ordinary good-stream campaign and complete replay after independent source review.

Adopt only the two functional paths and this evidence directory into the current root frontier. Do not execute the intermediate permissive-reader candidate or overwrite later root work with its parent tree.
