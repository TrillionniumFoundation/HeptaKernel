# Bitmap range SOURCE16 original data archive

All four original SOURCE16 JSONL streams are preserved as lossless gzip files. The actual archive process completed with exit 0, 325 stdout bytes and 0 stderr bytes. The collector read all 38 compressed pages and verified 2,270,977 compressed bytes before creating four binary Git objects.

| Original stream | Original bytes | Original LF rows | Gzip bytes |
| --- | ---: | ---: | ---: |
| observations.jsonl | 174560576 | 130400 | 2239290 |
| goldens.jsonl | 644896 | 1024 | 15969 |
| refusals.jsonl | 94999 | 70 | 1879 |
| domain.jsonl | 847388 | 576 | 13839 |
| Total |176147859 |132070 |2270977 |

The frozen archive process checked complete source SHA256 and LF counts while reading, then fully decompressed each result and checked identical original bytes, SHA256 and LF counts, with gzip CRC32 and ISIZE validation. Compression used level 6, an empty filename and mtime 0. No JSON values were parsed and reserialized by the archive process.

The collector checked every original compressed page SHA256, immutable version, complete-file SHA256/Git identity, regular-file mode and link count. Every binary Git creation acknowledgement matches the independently computed full compressed Git identity. Binary blobs were never requested through the UTF8-only Git reader. The collector did not launch another decompressor, producer, source test, compiler or native stage.

All 13 durable process files, the original report, complete stdout/stderr and original issued response are retained in private byte-preserving captures. Full original binary page responses and Git create acknowledgements are also private and completely read back. The public report explicitly projects only private path strings and preserves all 70 original JSON number tokens. The opaque private index binds complete original identities without publishing operational payloads or paths.

The earlier SOURCE16 full-start-response gap remains recorded by 3415a25adf9778d5d4f894f9460bd613de279d8a. Successful archival supplies the previously pending raw data; it does not recreate that missing earlier response or add native execution qualification. The independent collector completed 74 checks; root's final archive review and publication are separate.
