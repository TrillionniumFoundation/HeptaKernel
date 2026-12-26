# Hex SOURCE raw archive replay

This checkpoint publishes the complete bytes of six existing SOURCE output streams from the frozen Hex 59-file qualification. The original SOURCE process was not rerun. A separate, data-only standard-library archiver produced deterministic gzip streams and verified the original files before and after its reads.

## Files and byte identities

| Original stream | Raw bytes | LF rows | Gzip bytes | Actual binary objects | Raw SHA256 |
| --- | ---: | ---: | ---: | ---: | --- |
| `corpus.jsonl` | 16927739 | 3416 | 1249665 | 4 | `8be7f59a5667706c8f82461e4f731bcea609235776341a7758c9149ebed9bf21` |
| `goldens.jsonl` | 1362368 | 1024 | 22260 | 1 | `e843e94fd739a39f472b93117fbbe53cbe3908678fdd17cd7a437c7fa9cbd918` |
| `properties.jsonl` | 5297717 | 1160 | 282661 | 1 | `a941b368a7041f37c3cd28c09cf8168a1ad524149d2baf052d798bcfe80bcb16` |
| `mutants.jsonl` | 18584 | 16 | 1492 | 1 | `eff76abfaab4677ecb8232056e06ca4542da83df085023ff9cbb2317a2b8f3ac` |
| `parser-refusals.jsonl` | 5819 | 16 | 1480 | 1 | `1af269215f72b247bf959e7e0f0ba9842288c78eefe0b3aab3342af8d7a3aa96` |
| `refusals.jsonl` | 33077 | 112 | 1214 | 1 | `d1332119d7b6959b04ef4f6c97443a7937618bbe52a2b8810225172d2f8fb0de` |

Total: 23,645,304 raw bytes, 5,744 LF rows, 1,558,772 gzip bytes, 29 captured gzip pages and nine actual binary CREATE acknowledgements. Independent root replay reproduced all 513 per-file checks and matched each complete recorded result.

The five smaller gzip streams are stored whole under `gzip/`. The corpus gzip is stored as `gzip/corpus.jsonl.gz.part-000` through `part-003`, with contiguous byte ranges recorded in [root-row-map.json](root-row-map.json). Concatenate those four parts in numeric order before decompressing. Their complete gzip SHA256 is `2eb632c620bba0f747bbde760baeede9800edd767be19f3301d6b3bd69820b2f`. Its whole Git blob `e43b357479341d95a80d013c077f3ebaa12e31c6` is a computed identity, not a claimed whole-file CREATE. Each actual part has its own acknowledged Git identity.

The Git tree stores the published binary parts as ordinary 100644 data files. Their original captured metadata mode was 0600; both facts are retained separately.

## Complete replay inputs

Start with [root-result.json](root-result.json), [root-row-map.json](root-row-map.json) and [root-final.json](root-final.json). The map resolves original Git identities to exact published paths, including unchanged dependencies inherited from the preceding SOURCE and bitmap-archive checkpoints. Entries marked `reversible_private_slot_projection` must be restored with the listed supplied private slots and the pinned lexical projector before checking the original identity. Do not restore already literal placeholder strings in ordinary exact-original source files.

The frozen candidate is `ce2adbccad4dc86fee68e9a3a7772d6f9dae02c7`; its 24 complete inputs and checker reproduce 319 static checks. The final collector index is `ed81e9642896f2055062f969cd213ee44e9c1e68`, the complete six-file index is `05fc2b4b6f9c3ee6d6844fdd6ef8b09bfae6672a`, and the original Git receipt record is `2037f8b4e4659ee47bc79d311dad402dc153595c`. All are mapped to repository paths.

For each file, use its complete index and all original part capsules with `verifyHexRaw6CapturedFile(indexText, reportText, readCapsule, T, I, bindings, spec, pinText)`. The adapter is `e4e6fcb08204ac603552af9f290d6d984697cb57`; the unchanged streaming byte helper is `61010f3acf30ce85565148d6442db9ff5d42d67d`. The complete six-file index pins the consumer, Pako, JsSHA, lexical projector, specification and stdin pins. Require whole-result equality, not only a PASS label.

The byte replay verifies complete ordered compressed pages, immutable versions, per-page hashes, actual binary CREATE acknowledgements, gzip CRC32/ISIZE, complete compressed and uncompressed SHA256/Git identities, LF counts and final newline. It streams decompression; it does not evaluate the decompressed content or accumulate a whole raw working buffer.

## Original process and collection

The archiver has one actual process start, job `1a2af9bd5cb-d253-2a6d3`, exit 0, 301 stdout bytes and zero stderr bytes. The captured report contains 11,403 bytes. Report plus 13 durable files total 56,699 bytes. The report was captured by one fixed-version binary page; the durable files were captured by one complete UTF-8 batch. No binary pages are fabricated for batch-captured or empty files.

Root report/process qualification `b8c92ab4f187a2ad4c64930fc4684225a659adc3` retains 181 original capture checks, 13 adapter checks, 58 functional report checks, 23 process-provenance checks and 16 authority checks. The original runner mode was 0700; other durable files were 0600. The explicit stdin contains 1,893 bytes; environment and CPU quota were omitted in the exact archive request.

The collector's 85 original read-only records are mapped to complete original capsules and selectors. Its two local reader diagnostics and the original interrupted-before-dispatch event remain visible. They did not change the source or archiver, repeat H writes, repeat the producer or fabricate successful earlier calls. Historical intermediate records retain the state they had when captured; this checkpoint's root result records completion of the six full byte streams.

## Qualification boundary

This archive preserves the evidence for the already qualified bounded Hex SOURCE semantics. It adds no new semantic cases and makes no native compilation, native execution, timing, default-kernel or complete-Linux claim. All 1,050 retained source pins and all global completion gates remain unchanged. The separate task-slot and bitmap optimization work has its own qualification records.
