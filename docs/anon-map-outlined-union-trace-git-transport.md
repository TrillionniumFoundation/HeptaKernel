# Complete Git transport of the original anonymous union trace

The original `derived-union-trace.jsonl.gz` has now been read completely from its fixed recovered-file version and preserved through **22 Git text parts**. The 8,539,241 original compressed bytes reconstruct exactly to SHA256 `ef71b7f79fe206c4d0738e53107ffc232e374bc11da1cc86cca35986377373ad` and computed Git binary identity `bbafc144be90a1be5d3bbfe97bc093499d8bf0f1`.

This delivery creates the 22 base64 transport blobs. It does **not** claim that the complete binary Git object was created. The manifest lists the actual created blob for every part, its original decoded offset and length, and the full reconstruction identity. Decode each part separately in ascending index, concatenate the decoded bytes, and require the whole identity before using the file. Preserve the original gzip bytes; do not regenerate or recompress the rows.

## Complete byte verification

The source read used 131 bounded chunks, each at most 65,536 bytes, all bound to one file version:

`66306:107288107:8539241:1797497668510292487:1797497668514137063`.

Each chunk's independent SHA256, offset, size and next offset were checked. Every source byte was covered without a gap. The complete concatenated source bytes matched the expected SHA256 and Git identity already recorded by both the original child receipt and the earlier complete ZIP/archive recovery.

Each Git part represents 393,216 original compressed bytes, except the last 281,705-byte part. Every transport contains canonical base64 plus one LF. All 22 parts were created and fully read back. A separate pass then fetched all 22 complete remote parts, checked their text identities and strict base64 round trips, decoded them in order, and reconstructed the entire original gzip. The reconstructed full identity matched exactly.

The versioned read ledger is blob `7a2d6432a46ec76a72da7842fafb78fd52bc6a8a`. The complete remote reassembly receipt is `426035199feea332bf90178c1b14d7441dff58e0`; the transport manifest is `f6c4ce7090c22f82cf6c2e322464030dbdb97e4f`. The exact generic JavaScript byte-transport functions used for these operations are included as provenance. No archived project code was imported or executed.

## Original evidence and status remain distinct

The original child receipt `823ce1a64aadb39bd65e3862da7be05b7db6ade0` records `SHARDED_UNION_DATA_REVIEW_PASS`. Its derived trace is a union of the three original shard records, with 1,196 rows and 262,500,674 uncompressed bytes. Those numerical review results belong to that original child. This transport pass compares compressed bytes; it does not rerun the reviewer, original fixtures or HIA model.

The original parent CI run **50000915540**, job **154126731537**, remains **failure** at its original log-export contract. Recovering its retained artifact and child result does not relabel the run, change a cap, qualify a single complete model process, or add runtime/native/guest qualification.

The full original 508,410-byte `derived-union-permutation.json` is already preserved as Git blob `3222f78bc13164491e057099d4a956de46e63a80` in additional ready tree `4e139da0ecf1c71d651f15470ab35137b9913929`. That batch also retains the original invocation start/result, restoration and export-failure documents without reserialization.

The generic inner-archive recovery job's original terminal status was queried once correctly after an earlier invalid status request. The raw follow-up `fa1e4fa65bb3ccf0e23f2b4cf676db6571fc624e` confirms that original data-only process succeeded with exit zero and complete durable output. The earlier `339afa3ec9a158aa772ec96831a42616b115607b` INVALID_ARGUMENT observation remains historical and is not treated as exit evidence. The recovery process was not rerun.

Earlier delivery manifests accurately marked Git transport as incomplete at their publication point. This appendix closes that byte-transport gap while retaining those original records. All project/compiler/runtime profiles and original reports remain unchanged; full Linux acceptance remains HOLD.
