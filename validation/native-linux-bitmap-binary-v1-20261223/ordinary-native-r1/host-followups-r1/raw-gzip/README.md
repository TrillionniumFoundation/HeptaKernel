# Binary bitmap HOST: complete gzip preservation

The original archive job succeeded with exit 0, complete 324-byte stdout and empty stderr. Its original issued/start record, all 13 durable files (50,325 bytes), report, status and streams are preserved privately. The public durable index contains exact identities. The report is a labelled reversible path projection retaining all 40 original numeric tokens.

The two original HOST streams total 251,441,408 bytes and 111,360 LF rows. The executed producer compressed and decompressed them completely and verified their original SHA256. This collector obtained all 3,140,223 compressed bytes from 49 fixed-version original pages and created eight immutable binary Git objects with original acknowledgements.

journal.jsonl.gz is one complete 242,763-byte blob. observations.jsonl.gz is seven consecutive parts: six of 458,752 bytes and a final 144,948 bytes. Concatenate them in numeric order with no separator, verify the complete compressed SHA256 in the manifest, then decompress. The manifest records every part's SHA256, Git identity, offset and length. The complete observations gzip Git identity is computed-only; only its seven parts were created. No binary UTF-8 Git read was attempted.

The collector checked compressed file modes, versions and hashes before and after, recomputed whole gzip hashes from all original pages, checked header/footer lengths, and freshly verified both original uncompressed file identities. It did not rerun decompression, compilation, models, source suites or native code. The original producer's complete decompression result is separately identified.

One read-only MCP internal error at compressed offset 1,179,648 is preserved. Exactly the same path, version, offset and limit was manually retried once and succeeded; the producer was not restarted. A reader also initially confused the numeric start fingerprint with the durable request's SHA256 string. Both original schemas and exact tokens are retained and were compared against their appropriate fields.

The process capsule was fully read back. Per-part private capsules preserve complete raw page responses, metadata and binary creation acknowledgements, with actual create-only writes and independent whole file_info SHA256 confirmation. An additional body reread of those capsules is not claimed. Operational originals remain private; public artifacts contain labelled projections, indices and the authorized compressed numeric test records.

This evidence adds no native calls. The separate independent mathematical verifier remains a frozen unexecuted candidate until root starts it and collects its actual result.
