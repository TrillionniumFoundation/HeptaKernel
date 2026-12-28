# Fresh runtime101 evidence capsule

This batch preserves the complete successful fresh runtime101 rebuild v2 as
22,316 logical files. It reduces transfer size by storing each distinct file
payload once. The original report bytes and embedded absolute paths remain
unchanged.

| Recorded quantity | Value |
| --- | ---: |
| Logical files | 22,316 |
| Logical file bytes | 732,346,614 |
| Unique payloads | 1,000 |
| Unique payload bytes | 301,893,646 |
| Original tar.xz bytes | 40,966,740 |
| Deduplicated tar.xz bytes | 2,426,976 |
| Final actual restored files | 22,316 |
| Boundary refusal controls | 4 |

The original archive remains retained on the execution host. The capsule
reconstructs every logical file path, size, mode, and payload; it does not
claim to reconstruct the original tar container's metadata or compressed
bytes. It does not requalify the historical build whose artifacts were
previously missing, execute a kernel, or claim Linux acceptance.

## Contents

- The three capsule.part files reconstruct the deduplicated archive.
- capsule-manifest.json records the 1,000 unique payloads.
- source-manifest.json.xz contains the complete original 22,316-entry manifest.
  The exact uncompressed original manifest is also inside the capsule.
- verified-index-v2.json binds the final restorer, archive, original receipts,
  and final actual restoration.
- restoration-qualification-v2.tar.xz preserves all 14 qualification members,
  including the earlier reader and restoration, revised reader, complete
  execution source, reports, logs, and the sparse-payload refusal artifact.
- The individual JSON reports and execution sources support direct review.

The final restorer's SHA256 is
4053eb59dd78938a7e91f89f2cba13110897009fdc2b1e5509c3596ad2335362.

The final restoration independently checked every file's SHA256, size, mode,
single-link regular-file status, and the exact complete logical file set.
The four boundary controls cover a dot root path, GNU sparse metadata, sparse
metadata carried by a regular type, and an actual GNU sparse payload capsule.
The revised reader rejects those representations. The positive capsule has
only ordinary regular members.

## Restore

Run from the repository root. The output and receipt paths must be fresh and
their parent directory must already exist. Use a task directory with room for
the 732 MB restored files and the temporary 302 MB unique-payload cache.

    mkdir -p build/evidence
    cat validation/native-disk-init-runtime101-rebuild-v2-capsule/capsule.part-000 \
        validation/native-disk-init-runtime101-rebuild-v2-capsule/capsule.part-001 \
        validation/native-disk-init-runtime101-rebuild-v2-capsule/capsule.part-002 \
        > build/evidence/runtime101.tar.xz
    python3 -I -S -B tools/restore_disk_init_runtime_capsule_v1.py \
        --archive build/evidence/runtime101.tar.xz \
        --sha256 36c6a0a1e797fa7a3ef2d5036b24d83026885fc96145d2a5b14ca12fb20a17e8 \
        --output build/evidence/runtime101-restored \
        --receipt build/evidence/runtime101-restoration.json

The standalone reader verifies the archive digest before writing, validates
the complete manifest, rejects links and sparse members, copies independent
regular files, and rereads every restored file. Its execution-denying audit
hook prevents subprocess and process-spawn operations. It never executes
archived files or rewrites report paths.

The original runtime report retained inside the restored build has SHA256
7b776fc90692c57908d14a4c2ed5f5413973c6afe8df743d75399f8a64d1c950.
The complete logical restoration is an evidence transport qualification.
