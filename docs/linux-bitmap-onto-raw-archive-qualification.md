# Linux bitmap_onto complete raw archive qualification

The six original JSONL outputs of the qualified 78-file Onto SOURCE run are preserved and independently verified in full. The archive contains **40,494,573 original bytes and 5,415 newline-terminated rows**, represented by **1,837,632 gzip bytes**. The root independently replayed every retained compressed page and recomputed the decompressed SHA-256, Git blob identity, CRC32, ISIZE and line count. All six complete results match the collector results and the already qualified SOURCE report.

| Original stream | Original bytes | Rows | Gzip bytes | Actual binary objects |
| --- | ---: | ---: | ---: | ---: |
| corpus.jsonl | 19,766,608 | 3,984 | 1,046,164 | 3 |
| goldens.jsonl | 12,504,944 | 1,024 | 76,138 | 1 |
| properties.jsonl | 7,544,722 | 118 | 698,557 | 2 |
| mutants.jsonl | 538,929 | 60 | 11,684 | 1 |
| parser-refusals.jsonl | 6,880 | 33 | 2,819 | 1 |
| refusals.jsonl | 132,490 | 196 | 2,270 | 1 |

## Actual process and complete observations

The one archive producer completed with exit code 0, 309 stdout bytes and an empty stderr. It compressed the existing SOURCE outputs, verified the complete originals and decompressed results, and recorded stable source metadata. Its counters for project imports, project tests, compiler, decoder, library loads, subject calls and guest execution were all zero.

Root verification restored the actual report and 13 process files, including the complete supplied stdin: 14 files, 56,095 bytes, 14 original pages and 266 capture checks. The report reader passed 58 checks. The original process reader passed its natural 23 checks for this nine-field request, which includes stdin and omits CPU quota and environment. The unchanged process wrapper and its 14 authority checks replayed byte-for-byte; root additionally checked the exact endpoint, original request fields and normalized omitted values.

The six compressed bodies add 32 complete original pages. Their 515 original-page, binary-ACK and byte checks passed independently at root. Nine actual binary CREATE acknowledgements bind the published binary objects. Goldens, mutants, parser refusals and admission refusals each have one whole gzip object. Corpus has three ordered parts; properties has two. Their whole compressed Git identities are recomputed identities, not claims that whole-file Git CREATE acknowledgements exist.

## Preserved recovery boundary

The collector retains 90 known original H records over 20 complete files and 46 pages. After the tool runtime reset, it reused the 63 already retained H records, then made 27 expressly authorized read-only observations. An interrupted earlier goldens attempt remains recorded as an unknown zero-to-four H reads and possible Git operations. A new complete goldens read was captured separately. Some earlier ordinary Git CREATE/GET response strings were lost during the reset; fresh GET responses are labelled new observations. The nine binary CREATE acknowledgements are retained inside the opaque page capsules. No missing response was reconstructed as an actual historical observation, and no producer was restarted.

## Replaying the evidence

The [root result](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-result.json), [exact row map](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-row-map.json) and [root final](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-final.json) identify complete capsules, original process records, all actual binary parts and the unchanged replay helpers. [REPLAY.md](../validation/linux-bitmap-source-raw-archives-v1/onto78-r1/REPLAY.md) explains their order and the difference between actual binary objects and recomputed whole identities. Reversible identity-bound slots preserve private runtime strings in text captures.

This archival checkpoint leaves the 78 executed source inputs and all 990 retained source paths unchanged. Onto's original 65,536-instruction / 8,192-block performance contract remains BLOCKED. Native execution, default-kernel integration and full Linux acceptance continue to require their own implementation and verification work.
