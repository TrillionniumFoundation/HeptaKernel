# Anonymous-map outline author: original CI evidence

Run [49972354519](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49972354519), job [154033426085](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49972354519/job/154033426085), completed successfully at source commit `8e854b8cb7bd13aa9fc5896d1ca9307c5f99647e`. The API returned eight completed, successful job steps. The run was the existing development-branch workflow `.github/workflows/anon-map-outlined-source-author.yml`; this evidence retrieval did not trigger or rerun it.

## What actually ran

The original CI runner started the frozen Python author exactly once, with `-I -S -B`, `--check`, an empty `PATH`, and a 60-second child timeout. The original command exited 0. Its recorded elapsed time is 0.063881 seconds and its reported Python version is 3.12.16. These values come from the unchanged original report.

The 477-byte original stdout reports `TEXT_COMPOSITION_CHECK_PASS`, 76 original block occurrences, and five whole original helper functions. The original stderr is empty. This confirms that the frozen text author reproduced and compared the expected 72,419-byte HIA source. It does not supply HIA source-model results, native compilation, machine semantics, executable stack qualification, runtime activation, or full Linux acceptance. The original report records zero HIA model, compiler, linker, native-subject, provider, library-load, and guest calls; full Linux acceptance remains `HOLD`.

## Complete retained originals

The complete 70,435-byte decoded GitHub job log is retained as `raw/job.log` without line filtering or regeneration. Its SHA256 is `79e02a26db66206c56eb83671b0f283850f04efe126ed223d2386ec9eb259621`; its Git blob is `a3568bfc3f1bace9f98274532b4b50fa2d331c8e`.

The log contains one `HEPTAKERNEL_ANON_AUTHOR_ARCHIVE_V1` envelope. Its original gzip bytes are preserved by the complete base64 transport in `archive.tar.gz.base64`. Decoding produces exactly 34,966 bytes, SHA256 `5a978b76286aaa75d809e2db50a0e7a5461c50ec8781dd5f93a51dd9e066b914`, Git byte identity `56a829fc8b0f37894f7a1cfcfae9987216e6f9d6`. The base64 file adds one trailing line feed; the gzip payload is unchanged. The raw gzip identity describes the decoded original bytes and does not imply that a binary gzip Git blob was separately uploaded.

The archive contains exactly ten regular files, totaling 207,677 uncompressed member bytes. All original tar modes are 0600. The complete 225,280-byte tar stream passed gzip CRC32/ISIZE, USTAR header-checksum, extent, unique-name, and trailing-zero checks. All ten members are preserved in `original-run/`:

- The original 6,135-byte `report.json`, Git `3985440b9bd84efb0f516ceab58cf065138cbd81`.
- Original `author.stdout` and `author.stderr`.
- Seven complete input snapshots, including the hidden `.github/workflows/` path.

Every source snapshot was independently retrieved at the exact CI commit and compared byte for byte with the original archive member. The original report's seven input identities and nine artifact identities/modes match the recovered members exactly. The report and stdout remain their original bytes; no report or source JSON containing large integers was parsed and reserialized to create an alleged original.

## Independent data review

`independent-review.json` records the actual successful pure-JavaScript custody review. Its verifier and byte utilities are retained in `tools/`. The verifier checks the full original log, run metadata, archive, original report and streams, exact seven source inputs, raw command attribution, and all member bytes/modes. It also performs direct source-text checks: six original functions, eight candidate functions, 103 candidate blocks, 54 local call statements, 494 typed values, one unit statement, and complete byte equality of the five copied helper bodies.

The reviewer did not run Python, parse a Python AST, invoke the author, evaluate HIA, run a compiler or linker, load a library, call a provider, enter a guest, or change a branch ref. Its one recorded verifier invocation is a raw-data operation. GitHub retrieval supplies the external provenance boundary; the pure verifier itself performs no network access.

`raw/run-api.json` preserves the fetched run-API text. `job-observation.json` is explicitly a new transcription of the connector's structured job response, not a claimed raw HTTP response. `archive-member-index.json` is a new derived index and is not the CI's original `archive-manifest.json`.

The log also reports successful upload of Actions artifact 17079387086, 73,526 bytes, ZIP SHA256 `accc8080c10483aeed5bc9771b7c1eac4f942a03bb8514ac7b39bfd638c26e06`. This batch did not download that outer ZIP or its separate original archive manifest. Complete original run files were recovered from the independently checked log-embedded gzip instead.

## Custody and integration

All twenty integration payload files, including `delivery.json` itself, have whole-byte GitHub blob readbacks. `delivery.json` lists the other nineteen evidence files with their exact paths, sizes, SHA256 values, Git blobs, roles, and original-versus-derived attribution. `ready-tree.json` is the integration list; the parent agent owns any commit or branch update. The source author, its result, and the original run attribution are unchanged.
