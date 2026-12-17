# COMPARE saved-data CI 50082545310: complete original evidence

The existing run completed successfully at source `39ecaac1f313b3561ebd6dc033d5fc426b8d2ed1`, attempt 1. Job `154406958645` ran from 2026-12-17 15:38:51 UTC to 15:39:39 UTC; all ten official steps succeeded. No run was dispatched or repeated during recovery.

## Actual saved-data result

The original child report is `run/review/report.json`, schema `heptakernel.linux-percpu-counter-compare-saved-data-review.v1`, status `SAVED_DATA_NUMERIC_REVIEW_PASS`. It reviewed 2,213 retained records: 2,207 ordinary cases and six pre-entry alias refusals. The complete original attempt ledger contains 4,426 events. The only saved-review child returned zero after 0.565116 seconds under Python 3.12.16, using `-I -S -B`, empty PATH and the original 2,400-second timeout. Its exact stdout, empty stderr and two invocation receipts are preserved.

The whole 1,729,307-byte `run/review/checked-records.jsonl` is retained unchanged. Every checked-row identity matches the original trace index; ordinary names, statuses and output identities match the saved inventory. All ledger pairs match their original indexes, names and outcomes. The complete original `saved_trace_readback` and ledger-summary containers equal the saved review's corresponding containers. These are stored-data correlations; the numeric oracle and HIA model were not rerun by this recovery.

## Complete archive custody

The complete 3,889,764-byte official job log, including its BOM, contains four ordered FILE exports and 910 PART rows. Their complete canonical Base64 totals 3,716,104 characters, below the unchanged 24 MiB aggregate log cap. The four original exports are `evidence.tar.gz`, `archive-manifest.json`, `run/report.json` and `run/review/report.json`; all original byte counts, SHA256 hashes and Git blob identities match.

The original gzip is 2,725,258 bytes (SHA256 `c73e731d6b18ef32855effc1e244bf18ff5007601d7b0e60d0abe362ca8ee989`, Git `d885de61411d03ec4f3c173fa83b0dceff3c0995`). Its complete 5,867,520-byte tar contains 50 regular members totaling 5,824,908 payload bytes. Every payload, path and mode was checked against the original manifest and the parent's 49 artifacts plus raw parent receipt. All members have mode 0600, uid/gid zero and mtime zero. All 37 source files and six original evidence files were freshly read from the exact successful source commit and compared byte for byte with their archived copies: 43 paths and 4,042,530 bytes.

The nested original model gzip also passes full CRC/USTAR/member hashing: 64 original members, 4,895,570 payload bytes. Its 29 CI source copies and 25 model source copies match the corresponding retained bytes. The inner cases gzip was kept and hashed unchanged; it was not decompressed or numerically replayed here.

## Preservation and limits

All 50 original saved-review members, including complete source snapshots, original evidence, checked records, streams and invocation observations, remain in `evidence.tar.gz`. Selected raw reports and command outputs are also provided directly for review. `evidence.tar.gz.base64` is the exact complete canonical binary transport with one trailing newline; its full remote text was read back and decoded to the same original binary SHA256 and Git identity. The binary Git blob was created from those exact bytes. Direct binary-file readback after publishing is a separate pending step, recorded explicitly in `custody-review.json`.

The official Actions artifact is `17132633150`, ZIP size 5,460,530 bytes, official SHA256 `3beb2cbcc8652af9b5a1570ffbcf1c31de96ef369547c46331daa7de2e3e5c8a`. This recovery did not download that outer ZIP and does not claim an independently measured outer ZIP hash. It fully recovered and checked the inner original gzip from the complete log exports.

The recovery used only original generic byte utilities and stored JSON/text comparisons. No candidate, AST parser, HIA model, numeric reviewer, author, compiler, linker, native entry, provider, guest, host process or ref update was run. The original C overflow and S64_MIN equivalence, precise-sum fallback, caller/configuration/CPU/count/lock authority, live publication and full Linux acceptance boundaries remain unchanged; full Linux acceptance remains HOLD.
