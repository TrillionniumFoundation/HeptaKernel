# Reconstruct the retained current102 archive

Git stores the unchanged XZ byte stream in three ordered parts under `parts/`. The complete 23,956,132-byte file exceeded the connector's 16 MiB JSON request limit after base64 encoding; `archive-blob-limit-failure.json` preserves that transport failure. Splitting changed no archive member, compression byte, source record or guest observation.

From this directory:

```sh
cat parts/owned-getcwd-current102-evidence.tar.xz.part000 \
    parts/owned-getcwd-current102-evidence.tar.xz.part001 \
    parts/owned-getcwd-current102-evidence.tar.xz.part002 \
    > /tmp/owned-getcwd-current102-evidence.tar.xz
sha256sum /tmp/owned-getcwd-current102-evidence.tar.xz
```

The expected SHA-256 is `730b7e40192a289d4e6100b660eedde5d20a00fb5b63022e12c91102c435f541`. `archive-parts.json` binds every part's order, offset, length, SHA-256 and Git blob identity. Both the publishing agent and the root reviewer independently reconstructed that full identity from the parts.

The complete manifest is already an archive member. To read it and verify all 25,000 members without restoring the original absolute paths:

```sh
tar -xOf /tmp/owned-getcwd-current102-evidence.tar.xz manifest.json \
    > /tmp/owned-getcwd-current102-manifest.json
python3 -I -S -B verify_archive.py \
    --archive /tmp/owned-getcwd-current102-evidence.tar.xz \
    --manifest /tmp/owned-getcwd-current102-manifest.json \
    --expected-manifest-sha256 3bc86782f219a245e7f9416693b176d7c993d2e9c30897de727060da13ea5696 \
    --expected-archive-sha256 730b7e40192a289d4e6100b660eedde5d20a00fb5b63022e12c91102c435f541
```

This command verifies complete retained bytes and invokes no compiler, objdump or guest. The original `README.md`, `report.json` and readback receipts retain their original bytes and paths. Full native and saved guest replay requires the two separately pinned tool archives and the host environment listed there.

`github-ci-60b21e62.json` records the successful offline workflow at that exact source commit. It adds no guest execution credit. The original link R2, four real guest runs, saved replay and their independent review remain bound to the identities in this package. The later fresh ROG source build and its initial source-inventory failure are separate records under `../getcwd-current-source-r1-gap-20261221/`.

