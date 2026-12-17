# BRK stack source author: actual CI run 49976542993

This package preserves the completed, successful GitHub Actions run at source commit `396e89a2998e90119903dd1415ede2e2e0e0e7ed`, job `154047244285`. It records one invocation of the frozen text author with `--check`. The original CI report, author receipt, stdout, stderr, source snapshots and complete exported archive are retained without JSON rewriting.

## What actually ran

The original author `d9ef4d124fcb44ea71c0714dd9e4b4c90b0b9984` exited with status 0 under Python 3.12.16. The original parent report records 0.165401 seconds, 11 author inputs, five checked products and 20 complete source snapshots. The original author receipt and stdout are exactly the same 4,899 bytes; stderr is empty. All five generated products match the checkout at the successful run's exact commit. The CI runner parsed the author's Python AST and invoked the author once.

This is source reproduction evidence. No HIA model, compiler, linker, emitted subject, provider, native library or guest was run by this workflow. The outlined candidate's native stack bound remains unmeasured. Runtime activation remains false and full Linux acceptance remains HOLD.

## Original bytes and custody

`job.log` preserves all 667,876 original UTF-8 log bytes fetched for the job. `run-api.json` preserves the original successful run API response. `jobs-observation.json` is explicitly a serialization of the tool's structured jobs response, rather than a claimed raw HTTP body.

The log contains three complete exports, using 4,096-character base64 parts:

| Export | Original bytes | Parts | Git identity |
| --- | ---: | ---: | --- |
| evidence.tar.gz | 445,674 | 146 | 6382e6c6a49f4cb4f5b04a34d654ffcd721c16da |
| archive-manifest.json | 6,387 | 3 | 4f8d8f0a7b6972e75f1eb923552ca8d76c136c7e |
| run/report.json | 14,141 | 5 | 69b74f97e23047533ce8359e743ba219e0fc8f94 |

`evidence.tar.gz.b64` contains the original gzip encoded as base64, plus one final newline. Its transport identity differs from the original binary gzip identity. Decode the base64 to recover the original gzip; it is not a regenerated archive. Whole-gzip SHA256 is `06ad96951011742ce45920dfee7a3496865696eb67949c449c0c0b14a05b81a1`.

The gzip CRC and size, all 19 DEFLATE blocks, the entire 3,061,760-byte tar and all 24 regular members were checked. The members total 3,038,012 bytes and each original member mode is 0600. All 24 complete raw UTF-8 member contents are separately retained under `original-run/`, including the large prior stack report as an unchanged input. Its contents are historical evidence used by the author, not a new measurement of the outlined candidate.

The separately exported CI report equals the archived report byte for byte. Every member identity and original mode matches the original archive manifest; all 23 entries in the report's artifact inventory were recomputed. The author input and product identities were cross-checked against the archive and parent receipt. All 20 archived inputs were independently fetched again from their exact successful source commit and compared in full.

The Actions log records outer artifact ID `17082328303`, final size 903,889 bytes and SHA256 `ddb8b2530b91368c84ae2213884756276e26b89d15dd33b0dad8bf429b9830bc`. That outer ZIP was not downloaded here. The complete original inner archive and all of its members were recovered from the original log; the package does not claim custody of the outer ZIP.

## Verification scope

`verify-brk-author-custody.js` only reads saved strings, numbers and bytes. It checks the completed run/source attribution, exact log transport, gzip/tar contents, identities, source snapshots, original command, receipts and declared activity bounds. It uses the separately pinned `byte-utils.js` for byte hashing, base64, DEFLATE and tar parsing. It does not import project modules or execute the author, HIA, compiler or linker.

The actual verification passed and is recorded in `custody-review.json`. Original JSON files were parsed for data comparisons but were never reserialized as substitute originals. All provided blobs were read back in full. The independent peer custody review is a separate artifact and can be added without changing this original package.
