# Exact retained-image snapshot evidence

This batch records 64 actual ordinary native calls and six actual guest boots. Four guests copied a complete five-page retained V1 image through its actual mappings into an already ACTIVE workspace; two missing-right-domain cases skipped the call. No physical owner was transferred and the default profile is unchanged.

The twelve source files are listed by complete identity in source-manifest.json. Native input/output bytes, original compiler/admission artifacts, both executable images, all six guest full snapshots, fixtures and read-only transcripts are retained in the lossless delta capsule. The independent reviewer re-read and compared the source/evidence without launching a new native subject, compiler or guest.

## Recovering the exact capsule

Concatenate capsule.part000.bin through capsule.part004.bin in that order. The result is 2,546,764 bytes with SHA-256 3d5d0fde29eccbe47da7a3288c1e5b78bddb0e3e5ba7bf4a3997bcb87979c39f. Every part has its exact length and SHA-256 in capsule-manifest.json.

The archive contains original-paths.json, archive-members.json, inventory.json and original payload bytes. Each path either names a new payload member or an exact base_payload member identified by full bytes, SHA-256 and POSIX mode. The base is the frozen 111-object experiment's original-paths.json with SHA-256 7105a939338e5aced3c44c86f9d1d8027fd19bcb45165e94440eea70ebbc19cb, together with its declared native-planner dependency. These are payload identities: a lossless recompression of the same base tar does not change the dependency. Do not treat compressed archive byte identity as a substitute for checking the required payloads.

All 550 new payloads (203,288,988 uncompressed bytes) and all 769 required base payloads were actually decoded and compared. All 3,436 original current paths and modes were rechecked. The original 30 explicitly documented unavailable ancestor artifacts remain gaps in historical recursive retention; they are not inputs of the current 112 experiment and were not regenerated. The capsule does not claim historical report reconstruction.

Restore into an isolated filesystem containing the original absolute paths, preserving each file's recorded mode and refusing to overwrite conflicting files. Current scripts deliberately bind absolute source/report identities. Read the complete native and guest reproduction commands in docs/native-task-pair-image-snapshot-v1.md and docs/disk-init-task-pair-image-snapshot-v1.md. Saved replay needs the exact raw inputs and receipts, not only the human-readable summaries here.

The native-report and native-saved files are unmodified original receipts. guest-saved is the unmodified separate replay receipt. qualification-summary is explicitly an extraction from the original runtime and guest reports; their complete original JSON bytes are inside the capsule. independent-review.json and independent-review.py are the exact separate reviewer artifacts.

The original full-boot stack policy remains 65,056 / 65,536 bytes. HKUSR001 remains live through boot halt. Paired allocator issuance, old borrowing revocation and ownership V2 activation remain separate work.
