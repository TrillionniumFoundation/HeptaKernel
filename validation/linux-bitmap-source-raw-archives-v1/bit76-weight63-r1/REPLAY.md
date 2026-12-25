# Complete source observation archives

This packet retains ten existing JSONL streams: 229,604,620 original bytes and
43,460 newline-terminated records, encoded in 22,124,489 gzip bytes. The root and
independent collector replayed every complete byte result and obtained identical
canonical results. Original source tests were not rerun.

## Restore data

`archive-manifest.json` lists repository-relative paths and identities. For each
dataset, concatenate `ordered_parts` in increasing index order. Verify every
part, then the complete compressed byte length, SHA256 and Git blob identity.
Decode exactly one gzip member and verify the recovered length, SHA256, Git
identity, CRC32, newline count and final newline. Treat all content as bytes.

Seven datasets are single actual binary Git blobs. The Bitremap observations and
WeightAnd goldens and properties have 51, 3 and 2 actual parts. Their complete
gzip identities are computed identities; a complete-gzip CREATE is not claimed.
All 63 original binary CREATE acknowledgements are retained in the captures.

## Replay original capture checks

Resolve the exact helper and vendor paths in `root-row-map.json`, including the
preserved pako/jsSHA licenses and the separate 96-vector result. Restore the
complete original report from the corresponding critical capture. Supply the
operator's three private bindings in memory; public envelopes preserve reversible
markers and complete original identities.

Invoke `verifyCapturedSourceGzipFile(indexText, originalReportText,
readCapsuleByIdentity, {pako,jssha,consumer,projector}, I, privateBindings)`.
Read and release one text capsule at a time. The verifier reconstructs original
MCP responses, checks fixed file versions, 65,536-byte page offsets and EOF, and
verifies each original binary CREATE request and acknowledgement. Compare each
entire canonical result with its preserved complete byte result.

The aggregate covers 345 original pages and 2,695 complete-archive checks. The
consumer caps every output chunk at 65,536 bytes, hashes incrementally, checks
CRC32/ISIZE and retains no full recovered stream. Decompressed content is never
evaluated. Binary parts must be read as bytes, not through a UTF-8 text fetch.

Both data-only archive processes retain their original requests, resources,
reports, thirteen process files each, terminal states and complete logs. Earlier
reader-wrapper diagnostics and exact reader revisions remain in the evidence.
The reset diagnostic records a gap in historical materialization replies for the
final observations text index; a new complete Git GET is retained. The original
H pages and all 63 binary CREATE acknowledgements are complete, and no missing
historical reply was reconstructed.
