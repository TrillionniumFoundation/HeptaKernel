# Bitmap bulk SOURCE20: complete original data archive

All six original observation streams from the [qualified source tuple](../README.md) are retained as deterministic gzip files. The archive preserves all 37,980,833 original bytes and 17,176 newline-terminated records in 1,275,281 compressed bytes.

| File | Original records | Original bytes | Gzip bytes |
| --- | ---: | ---: | ---: |
| corpus.jsonl.gz | 3,006 | 14,485,571 | 869,535 |
| goldens.jsonl.gz | 1,152 | 1,611,456 | 29,481 |
| mutants.jsonl.gz | 70 | 118,193 | 8,918 |
| parser-refusals.jsonl.gz | 32 | 503,514 | 8,749 |
| properties.jsonl.gz | 12,724 | 21,073,348 | 354,704 |
| python-observer-pin-refusals.jsonl.gz | 192 | 188,751 | 3,894 |

## Verification

The one root-started archive process exited successfully with complete 309-byte stdout and empty stderr. It read the six existing immutable files, used gzip level 6 with an empty filename and zero timestamp, then fully decompressed each output and compared SHA256, byte counts, record counts, and final newlines. Every original source file retained its version, size and mode. This step imported no project module and ran no project test, compiler, decoder, native subject, or guest.

Root verified 74 checks against the complete original report, all thirteen durable process files, the original issued request, terminal authority and full streams. The collector separately retained all 24 fixed-version binary pages and eight original page capsules, and verified six actual base64 Git-create acknowledgements. Root reviewed those original acknowledgements and complete byte-extent metadata; root did not repeat every binary page read or perform a second decompression. The GitHub connector accepts UTF-8 text reads and no binary Git GET is claimed.

[Root review](root-final-review.json), [row map](root-row-map.json), [root checks](root-checks.json), [archive report projection](archive-report-projection.json), and [collector verification](collector-complete-summary.json) bind the source and outputs. The projection labels private paths and file versions while preserving all 100 original numeric tokens. Raw requests, host paths, original versions and complete process/page responses remain in the private retained capsules.

An earlier derived index incorrectly labelled the original report as mode 0644; its actual mode is 0600. The corrected index and this review preserve both the original report bytes and the earlier index. No producer was rerun to replace evidence.

## Remaining work

The existing 20-control HIA source qualification and all 39 tested source files remain unchanged. Ordinary native qualification and default runtime integration remain open. This archive adds no syscall, source-family, whole-system, guest, or full-rewrite completion credit.
