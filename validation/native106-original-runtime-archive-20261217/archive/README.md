# Complete original 106 runtime archive

This artifact preserves the completed native job `1a286a6e7a4-774e-3bba`, source commit `3d282b5fc6bad2127f00188ec6ce27c4be43793a`, its fixed successful runtime revision, the selected original controller/build records, and the earlier 54 failure. The full selection is recorded in [archive-execution-report.json](../completion/archive-execution-report.json).

## Exact retained bytes

| Artifact | Bytes | SHA-256 | Actual Git blob |
| --- | ---: | --- | --- |
| [originals.tar.xz](originals.tar.xz) | 6,144,632 | `22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07` | `9b1e2c45e349903915dd88ecd54f9f66e9eb9823` |
| [originals.tar.xz.base64](originals.tar.xz.base64) | 8,192,844 | `6955e70e7906924bdff449bae15db3d2a8d634719b6629c4ad0a0458e63de816` | `02585ca10388d2631016a0eb9eff6077941a55a2` |

The entire base64 file was fetched from Git, compared byte for byte, decoded, and hashed again. [git-readback.json](git-readback.json) records the actual PASS. The connector supports UTF-8 reads; the complete text readback provides exact recovery of the uploaded binary archive.

## Contents and original verification

The archive contains the original 39,330,308-byte `index.json` and 1,145 content objects. The index preserves 26,242 original path entries: 24,558 regular files, 1,680 directories, and 4 symlinks. Logical original regular-file content totals 1,330,062,365 bytes. Content deduplication affects storage only; the index retains every original path and identity.

The embedded index SHA-256 is `9da1440f065736a2364af1237b833eec28372f5e38ae1351c691e9a4ee532ff0`. Its computed Git identity is `d98fb2cdb3e08dd651a8ab6bc449d4a4e3eb6a77`; the index is retained inside the complete archive.

The original archive engine reopened all 1,146 tar members, compared all 854,025,644 stored object bytes against the original files, checked the complete XZ footer, and rejected trailing bytes. It then fully rehashed all 24,558 original regular files and confirmed the selected original paths, types, metadata, and bytes remained unchanged. [roundtrip-report.json](../completion/roundtrip-report.json) preserves that original result; [archive_engine.py](../preparation/archive_engine.py) is the exact executed engine.

## Transfer and recovery evidence

The original archive was transferred in 129 byte-bound pages. The first 36 pages were recovered from the retained prefix after a client workspace generation changed; every remaining original read response is retained in [recovery](../recovery/). [progress-129.json](../recovery/progress-129.json) identifies all response blobs and the exact original manifest.

Each page's encoded and decoded SHA-256 was checked. [byte-join-report.json](byte-join-report.json) records contiguous reconstruction, duplicate rejection, and the complete archive hash. This final join uses retained copies that had already passed per-batch Git readback. The separate attempts to fetch every source response again, including their retrieval failures, remain in the recovery evidence. The final complete base64 Git readback succeeded.

The complete archive preserves original file bytes and report text. The archive operation ran zero project verifiers, zero native/HIA tests, zero Linux observers, and zero guests. Full Linux acceptance remains HOLD; this artifact records evidence retention, with no change to runtime or guest qualification.
