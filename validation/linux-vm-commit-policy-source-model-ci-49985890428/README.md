# Original Linux commit-policy source-model CI: run 49985890428

This directory preserves the successful original CI run at commit `be37d6e3ce356cb049d18ad4b483ad28fa23b04c`. The official run and its single job `154077749115` completed successfully. All ten recorded job steps have a successful conclusion.

The retained model receipt reports **3,745 ordinary source-model entries and returns**, plus **six pre-entry alias refusals**, for **3,751 attempts**. The parent started the frozen `7ee499965b3cd57fc394a1210b7a4e6b98fad38d` driver once; its exit code was zero after 12.068529 seconds. That driver used the original `17640f77dd5ccaeb1a67042ca2006145cf1b286d` source interpreter with the unchanged 2,000,000-step and 32-call-depth limits.

These counts come from the original model, parent, invocation-result and stdout receipts. This preservation pass performed **byte custody only**. The independent saved-data numeric review remains a separate prerequisite.

## Complete original evidence

`job.log` is the complete 2,387,240-byte original log. Its four FILE/PART exports were reconstructed in exact order with 538, 4, 8 and 5 parts. The raw CI and model JSON bytes under `original-run/` were not parsed and reserialized for delivery.

`evidence.tar.gz.b64` is a reversible base64 transport of the complete original 1,651,730-byte gzip:

- SHA256: `3690d08b004d22208c4b3d545f99197302e3725ec693137f86de2a97e2d975d2`
- Git blob of decoded gzip bytes: `71839853bacb8ea5b2151f20761adeb60962d314`

The unchanged generic byte reader verified outer gzip CRC and ISIZE, all 88 DEFLATE blocks, the complete 7,024,640-byte tar, and all **43 regular members**, whose contents total 6,984,803 bytes. Every member's size, SHA256, Git blob, mode, uid, gid and mtime was checked. All actual member modes are decimal 384 (0600). Tar checksums, path safety, padding and trailing zero blocks were checked as well.

All 43 original members remain available inside that archive at their exact original paths and modes. In particular, this includes the full original case inventory, `cases.jsonl.gz`, attempt ledger, trace-record index, 20 model files, 18 parent input snapshots, two original streams, two invocation receipts and parent report. The inner case gzip was treated as opaque bytes: it was not decompressed or numerically reviewed here. Selected original reports, streams and invocation receipts are also delivered directly for convenient access; these duplicate the archived bytes exactly.

`archive-manifest.json` is the original producer's raw manifest. `archive-member-index.json` is a separately named derived index of the actual tar members. `custody-observations.json` and `custody-review.json` record the independent full-byte checks.

The 18 source blobs were freshly fetched and compared to complete archived parent inputs. Their 15 model-input copies also match completely. The actual driver, unchanged model core, final CI runner and workflow are therefore byte-bound. This review does not claim a separate enumeration of the source commit's Git tree; commit attribution also relies on the original receipt and official run/job metadata.

## External artifact boundary

The official artifact metadata lists artifact `17086576355`, size 3,282,605 bytes, and digest `sha256:2341de48fd38515e5ce94f36efb1f52d657330dd027f9609e5f467eddedfaab6`. That outer Actions ZIP was not downloaded during this review, so its digest is retained as official metadata rather than a newly calculated ZIP hash. The complete inner exported gzip was independently calculated and verified as described above.

## Qualification boundary

The original CI and original source model succeeded. This byte-custody pass did not execute Python AST checks, authors, fixture generators, HIA parsers, source models, compilers, linkers, native subjects, providers, native libraries or guests. It did not trigger a CI run or move refs.

This is not live process/MM authority, genuine kernel accounting, a runtime hook, a privileged execution test, a native-object proof or full Linux acceptance. Runtime activation remains false and full Linux acceptance remains HOLD. The separate frozen saved-data reviewer must check the recorded numeric cases before its own actual qualification can be recorded.
