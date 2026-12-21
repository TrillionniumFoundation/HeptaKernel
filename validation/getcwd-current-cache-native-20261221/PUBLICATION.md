# Publication of the actual current102 cache

The complete cold-build and cache-hit archive is published as 18 ordered slices of at most 1 MiB under parts/. Reassemble the exact order in archive-parts-local.json and check every length and SHA256. The original archive-parts.json preserves the producer's identities; every local slice matches its original byte identity without recompression.

The full compressed archive has 18,149,920 bytes and SHA256 1f9915cdd60f679ba73d49510427ccb5a300848846b8271ea51e9fa1eef1df26. Its embedded manifest.json has 47,433,561 bytes and SHA256 405a64069cce3101674599efd622efbfb623aad8efc9801667ffc63932db7921. Extract that single regular member without rebasing report paths, then run:

    python3 -I -S -B verify_archive.py --archive current102-cache-cold-hit-evidence.tar.xz --manifest manifest.json --expected-manifest-sha256 405a64069cce3101674599efd622efbfb623aad8efc9801667ffc63932db7921 --expected-archive-sha256 1f9915cdd60f679ba73d49510427ccb5a300848846b8271ea51e9fa1eef1df26

The fixed-version transfer read each of 277 blocks once. The independent local CLI verified all 25,775 members, exact types, modes, sizes, hashes, complete tar identity and external manifest mappings. The remote package additionally read every member of both pinned compiler/QEMU archives and reread all live evidence/tool files. The local CLI did not repeat those external archive member reads. Full large manifests remain inside the archive instead of being duplicated in Git.

The archive retains 602 source files, all original native/image/transport output, four completed cold CLI stages, an actual cache hit with two independent saved-verifier stages, exact unchanged managed-link targets, and the original source-preparation and packaging failure records. The packaging job's completed durable records are adjacent to the archive because a running job cannot include its own future completion. Managed symlinks are represented by explicit target records, not tar symlink entries. Original absolute report paths remain unchanged.

This publication adds zero native calls, HIA compiler invocations or guest executions. Default-runtime integration and full Linux acceptance remain unqualified (HOLD). Read README.md for the original execution scope and external host/tool requirements.
