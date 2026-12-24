# GCD original source streams: complete lossless archive

The three pending original streams from source job `1a2a72d1f9b-d253-19eaa` are now fully preserved. The archive job `1a2a753ca3b-d253-1a429` completed with exit 0 and complete 291/0-byte output. It read the original corpus, call-events and properties files at their fixed versions, compressed them with XZ/CRC64 preset 6, then fully decompressed each archive and matched its original byte count, SHA256 and newline count. The source files retained their bytes, modes and versions throughout.

| Stream | Original bytes | Original lines | Complete XZ bytes |
| --- | ---: | ---: | ---: |
| call-events.jsonl | 5,242,348 | 32,940 | 270,556 |
| corpus.jsonl | 9,693,987 | 14,880 | 372,504 |
| properties.jsonl | 1,224,812 | 1,468 | 54,836 |
| Total | 16,161,147 | 49,288 | 697,896 |

All 12 original binary read pages, three actual whole XZ Git blobs and their create receipts are preserved under `raw/` and `captures/`. No binary Git object was read through a UTF8 decoder. Original metadata is separate from repository file modes. The raw uncompressed Git IDs in the original source report remain content identities; the actual objects added here are the complete XZ archives.

The three small original JSONL streams were already preserved in [the source qualification](../source-r1/README.md). Together the two records cover all six source streams: 16,433,488 original bytes and 49,472 lines. The earlier pending entries are retained as historical records; this increment closes their transfer.

The complete original archive process has all 13 durable files and its full report. `complete-original-text-records.json` preserves the original multi-file text response, matching fixed-version metadata and actual create/full-readback receipts. `complete-script-inverse.json` records all five textual changes from the previously executed archive helper; its four complete validation and streaming helpers are unchanged.

This stage only copied and losslessly archived existing raw bytes. It did not rerun the original source tests, interpreter, native campaign or guest. All source-family, syscall and whole-kernel statuses remain unchanged.
