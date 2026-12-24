# LCM SOURCE20 R2 — original raw JSONL XZ archive

The completed archive preserves the three original large JSONL streams from LCM SOURCE20 R2. The source job was not rerun. The existing archive job `1a2a76870e2-d253-1a729` compressed and fully decompressed every original byte, verifying source metadata, SHA-256, byte count, newline count and terminal newline. Its original report is `489f4874adf2e5b16e2ebdfec143c69d19b03971`.

## Actual binary artifacts

| Original XZ file | Bytes | Actual Git blob | Original pages |
|---|---:|---|---:|
| `call-events.jsonl.xz` | 513,024 | `1d0b8eda881c7f9c99c961bca28054719f2c7512` | 8 |
| `corpus.jsonl.xz` | 1,520,440 | `9c987e0624176259fce8ffcad83cc5f6d1562277` | 24 |
| `properties.jsonl.xz` | 126,384 | `3fb781f955a7223dee1eed933d049054cb33ffd6` | 2 |

The three XZ files total **2,159,848 bytes** and preserve **71,456,137 original JSONL bytes / 96,344 newline-terminated records**. The original files are `call-events.jsonl` (11,796,558 bytes / 64,328 lines), `corpus.jsonl` (53,012,313 bytes / 29,760 lines), and `properties.jsonl` (6,647,266 bytes / 2,256 lines). No JSON parsing, rewriting, sampling, source tests, models, compiler, native calls or guest execution occurred in this collection.

## Complete transport evidence

All 34 original binary pages were read sequentially with a fixed original version and a maximum of 65,535 bytes per page. The collector verified every page offset, length, version, EOF and chunk SHA, followed by full SHA-256/Git identity and unchanged file information including mode `0600` and single-link metadata. Each file was then created as one complete Base64 Git blob. Original binary-create responses are retained.

Each companion JSON capsule contains the original before/after `file_info` responses and every original MCP Base64 page. Each text capsule was actually created and fully read back; its pages were independently reassembled again in memory and checked against the complete compressed-byte SHA and actual binary Git identity. The binary blobs were **not** fetched through the UTF-8 Git endpoint, and no direct binary Git readback is claimed. The full-read text capsules are an additional lossless copy of the compressed bytes.

Original filesystem modes and versions are preserved in the manifest. Git artifact entries use mode `100644`; this does not replace the recorded original filesystem metadata. The raw uncompressed JSONL Git values remain reported computed identities, not actual separately-created raw blobs.

## Bound provenance and scope

- Original SOURCE20 report: `5b6a19a8c8434c008a21ff3c5cf3c4e8f72e0a2f`.
- Original SOURCE20 capture: `305f08a18ac8a29903cc224408e536f513f3afd4`.
- Archive exact request: `988484926989aa41aeff62905380cfd74f1f2bb9`.
- Root archive release: `7b37a067c46391fdd3ad186252793ff4ff790b08`.
- Original issued/start record: `8333cc80ff7ccb6bf547413a3f72983010283e66`.

Root owns the already-complete archive command and 13-durable text evidence. This binary-only collector did not duplicate those host reads, start any process, recompress, modify source files, or write main. All 61 collection integrity checks passed. The original LCM R1 preparation failure remains separate and unchanged.
