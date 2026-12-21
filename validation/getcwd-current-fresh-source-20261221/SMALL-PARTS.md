# GitHub publication in one-MiB parts

The publication uses the 18 ordered files listed in `archive-small-parts.json`,
under `parts-1m/`. Each file is at most 1,048,576 bytes. Concatenate them in
ascending numeric index to recover `fresh-current102-source-transport-evidence.tar.xz`.
Its exact size is 18,590,916 bytes and its SHA256 is:

    c3c87afe2dde9638f4d7ed74dcb62c50b314b77934fc4ffd56375c25080ce71a

From this publication directory:

    cat parts-1m/fresh-current102-source-transport-evidence.tar.xz.part??? > fresh-current102-source-transport-evidence.tar.xz
    sha256sum fresh-current102-source-transport-evidence.tar.xz

Then follow the saved verifier and replay instructions in `README.md`.
The original `archive-parts.json`, `publication-files.json`, and
`source-blob-manifest.json` remain unchanged historical records of an earlier
three-part local distribution. Those three binary parts are retained locally;
they are not the binary inputs for this 18-part publication. The full plain
manifest is embedded in the reconstructed XZ and is not duplicated in Git.

Every one-MiB part was created from the already fixed-version downloaded and
independently verified local XZ. Every GitHub create_blob response was compared
with the actual local `git hash-object` result and retained immediately.
`github-small-blob-receipts.json` aggregates the original responses.
`publication-source-blob-manifest.json` identifies current publication files.
The uploader created blobs only. The coordinating task owns the commit and ref.

The original fixed-version remote download used 284 bounded reads.
`chunk-readback.jsonl.gz`, `download-receipt.json`, and the local verifier
command/status/streams retain that audit. The local verifier checked all
25,730 regular archive members, including the embedded manifest, and returned
exit 0. External tool archives were not downloaded locally; the earlier remote
verifier read both complete tool archives and retained its result.

All original files and failed attempts remain retained. Packaging adds zero
compiler, native oracle, or guest runs. Full Linux acceptance remains HOLD.
