# Complete bitmap_fold source observations

Checkpoint 229 preserves all six original JSONL streams from the twenty-test Fold SOURCE campaign published at checkpoint 228. The original SOURCE process was not repeated. A separate data-only archive process completed with exit 0, and root independently replayed all compressed bytes from the original fixed-version read captures.

## Complete data

| Stream | Original bytes | LF rows | Gzip bytes | Actual binary objects |
| --- | ---: | ---: | ---: | ---: |
| corpus.jsonl | 29,175,973 | 2,618 | 3,021,035 | 8 |
| goldens.jsonl | 13,660,320 | 1,024 | 1,164,492 | 3 |
| mutants.jsonl | 203,669 | 18 | 4,139 | 1 |
| parser-refusals.jsonl | 3,243 | 16 | 1,369 | 1 |
| properties.jsonl | 3,252,148 | 180 | 271,069 | 1 |
| refusals.jsonl | 23,790 | 122 | 965 | 1 |

The total is **46,319,143 original bytes**, **3,978 LF rows** and **4,463,069 gzip bytes**. All 73 original binary pages and fifteen binary CREATE acknowledgements were checked. The six complete independent byte-verification results match their collected expected results in full: 696 byte checks, plus 55 root bindings to complete metadata, original SOURCE identities and totals. Both gzip CRC/ISIZE checks and an independent CRC/ISIZE computation pass.

The report and thirteen runtime files supply a further fourteen complete original files totaling 62,866 bytes. The 58 report checks and 25 process checks bind the exact request, launch nonce, exit witness, complete 309-byte stdout, empty stderr and original terminal state. Whole capture strings, file versions and physical modes remain in the reversible receipts.

## Files and reconstruction

[archive-manifest.json](archive-manifest.json) maps every public role and ordered binary path. Four streams are single gzip objects. The two larger streams are stored as ordered gzip parts: eight for corpus and three for goldens. Their whole-gzip Git identities are computed identities; each listed part has its own actual binary CREATE acknowledgement.

From this directory, the following pipelines verify raw data without executing or retaining its JSONL contents:

```sh
cat raw/corpus.jsonl.gz.part-* | gzip -dc | sha256sum
cat raw/goldens.jsonl.gz.part-* | gzip -dc | sha256sum
gzip -dc raw/mutants.jsonl.gz | git hash-object --stdin
```

Use the exact expected raw digests and byte/line counts in the manifest. Ordered parts must be concatenated in their zero-padded filename order. No decompressed JSONL is evaluated by the independent reader.

## Full receipt replay

The manifest supplies the fixed integrity helper, lexical projector, UTF-8 page restorer, process reader, report reader, pako, jsSHA, streaming consumer and complete-file byte verifier. Resolve a role to its recorded repository path and check its full identity before evaluation. The `candidate-capture_factoring` helper restores the report capture inside `critical`; its complete `body_text` is the original report used by the report and gzip readers.

Call `verifyCapturedSourceGzipFile(indexText, reportText, readCapsule, implementations, integrity, bindings)` for each file index. `readCapsule` resolves the requested capsule identity through the manifest; implementations contain the complete pinned pako, jsSHA, consumer and projector texts. Compare the entire canonical result with the corresponding independent result file. The three private path bindings are required to restore original receipt metadata; their exact byte lengths and SHA256 identities are retained in each reversible envelope. Raw gzip decompression and digest comparison do not require those bindings.

The frozen candidate replay also reproduces 318 checks, including its separately identified synthetic report controls. The actual process and complete-byte checks remain separate from those synthetic checks. Original reader diagnostics and the successful original responses are retained.

## Scope

The original 69 Fold SOURCE inputs, twenty successful tests and 65,536/8,192 limits retain their checkpoint-228 identities. This archive closes the independent original-body preservation step. The publication retains all 913 previously pinned source paths. Native/default-kernel integration remains open, and no full-Linux acceptance gate is promoted.

See [root-result.json](root-result.json), [root-row-map.json](root-row-map.json) and [root-final.json](root-final.json) for the complete qualification and exact publication map.
