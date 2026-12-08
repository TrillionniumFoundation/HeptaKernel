# Native F_DUPFD_QUERY: standalone host evidence

The final **dupfd-query-r2** campaign is **PASS** for resident canonical-graph identity queries. Candidate commit: `3472af9f561ddc2f27990c65b4bb3844c7a7986e`; root tree: `25beea71e3afeacdb9bb3a1a04ce0c3cc18ce0f7`. The entry accepts saved request128, reply96 and state8992, returns transport status plus a full64 reply, and leaves the entire canonical state unchanged. **Guest executions:0. Full Linux acceptance:HOLD.** This package does not qualify the unified router, guest transport, concurrency or general fcntl behavior.

| Final observation category | Count |
|---|---:|
| Directed complete request/reply/state comparisons |2859|
| Persistent history events |215:176 queries +39 retained-owner operations|
| Prepared I/O invariance cases |16|
| Actual Linux query comparisons |1296|
| Additional Linux cursor/status/descriptor-flag probes |46656|
| Protected-memory calls |40|
| Normally returning compiled negative controls detected |12|

The actual Linux reference runs on host **6.18.64**. The pinned Linux source `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` is the semantic source reference and was not booted. The independent-open/same-inode cases distinguish OFD identity from inode identity; aliases, high register bits, close/reuse and complete state immutability remain explicit. Runtime generation-boundary cases exercise OFD epochs; this evidence does not invent separate maximal-FD/inode test counts.

## Preserve the failed attempt

**r1 remains FAIL.** Production checks completed, but the inode-identity negative-control source reused block-argument names and was refused by the compiler. The original exception, partial control report, source and complete run/log remain unchanged. **r2 remains PASS**, after correcting only that test mutation's names. Production source/object/text identities match across both runs. Failed-run repetitions are not added to final coverage; DETECTED controls are negative outcomes, not implemented features.

## Archive contents and verification

`complete-evidence.tar.xz` preserves every file in r1/r2 and both external logs, all frozen input bytes including the pinned Core compiler, the seven changed candidate files (including documentation/Make/CI), raw candidate commit/root-tree objects, and the three original Linux fcntl source blobs. Committed Make/CI/docs bind the candidate; they do not represent another executed CI run. `candidate-binding.json` records exact object identities and links every frozen input to its archive member.

The archive contains **187 regular members**, **6,165,604 uncompressed bytes**, and is **247,088 compressed bytes**. SHA-256: `78be6f874ea2ba18a4f28ebffa901b43645561c498c2c9cd9c3ce127f0745078`. Every member's bytes, hash and mode matched on readback and fresh extraction; originals were reread unchanged.

`complete-evidence-manifest.json.gz` supplies per-member hashes/modes. `final-report.json.gz` is a byte-exact compressed copy of r2/report.json. `summary.json` keeps final counts and named controls; `archive-verification.json` keeps the readback receipt. Run `python3 verify-evidence.py` in this directory to verify archive integrity without executing archived code. No campaign was rerun during packaging.
