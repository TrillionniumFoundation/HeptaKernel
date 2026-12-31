# Complete local capsule and fresh-restore result

The first byte-preservation pack and first fresh restore both passed. The capsule contains 1,027 regular files totaling 84,556,377 bytes, including the 182-file source stage, 43 qualified tools, seven external tools, complete native build and run artifacts, seven original terminal reports, and 125 explicit preparation/capture records.

The compressed stream is 25,378,400 bytes in four ordered parts. Every restored member's full bytes and original mode matched; the compressed and uncompressed stream digests matched; the original campaign paths were neither reopened nor written during restore. No qualification was repeated.

This commit publishes the exact capsule/seal/member metadata, both preservation source programs, complete source/delta/review history, the seal generator and input specification, pack/restore process captures, and the 1,027-member restoration index. The execution environment disconnected before binary upload started. Original-file presence was not observed because the read-only check was rejected before process creation. The four original parts await restored file access; no binary POST was attempted. See host-disconnection.json.

See [capsule.json](capsule.json), [pack report](report.json), [fresh-restore report](byte-restore-report.json), [restored member index](restored-files.json), and [metadata publication record](metadata-publication.json).
