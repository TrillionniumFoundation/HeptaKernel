# Original ordinary32 data-recovery receipt

This verifier joins the original run `50423282054`, job `155578569878`, first attempt and committed head `6b30d5e2d8c32135d00bc0f27a5f6d43ce131168` with the complete original O32-DATA job log. An API record that is still queued is rejected.

## Interface

`verifyOrdinary32ProviderReceipt(input, H)` takes the complete UTF-8 strings `run_json`, `jobs_json`, `log`, `request_text`, `index_text`, `dependencies_text` and `reader_source`. Obtain run/job/log records from the original GitHub API calls; do not synthesize successful terminal records. The three source texts and saved-data reader are checked against fixed whole-file identities before use. `H` supplies the existing reviewed whole-byte hash, UTF-8 and canonical base64 helpers.

The fixed reader reconstructs all six exported files and validates the whole transport, including both complete gate files. The receipt then checks the original successful server run/job/steps, zero restorer exit, complete stdout and stderr, both final reports, all 1,583 original member identities, the ordered 31 original providers plus two gates, both input readbacks and the exact 38-file pre-report inventory. Independent failure markers or incomplete exports cannot qualify.

Start and terminal JSON are deterministic in the fixed wrapper. The verifier reconstructs their complete expected bytes and requires their SHA-256 and Git blob identities to equal the original wrapper's recorded inventory. This is explicitly identified as reconstruction checked against recorded identities; those two files are not among the six directly exported payloads.

## Meaning of a future passing result

`ORIGINAL_DATA_RECOVERY_VERIFIED` establishes the original successful data-restoration evidence and availability of both complete gate data files. The runner recorded full readbacks of all 33 selected copies; this transport independently returns six whole files, including the two gates. It does not transfer the other 31 provider payloads, admit an ELF gate, build the candidate ordinary32 bundle, load native code or execute a guest.

Keep the complete original API and log bytes with any accepted result. The API service is the provenance boundary: this data function checks the supplied records but does not authenticate arbitrary caller-provided JSON by itself.

## Validation so far

The source parses in the JavaScript executor. Twenty-four bounded admission controls executed: one refusal of the actually observed queued run, and 23 synthetic API or pinned-input boundary refusals. The synthetic successful API shape with an empty log is also rejected. These controls deliberately accept no original receipt and execute no final report-payload validation, decompression, gate loading, native code or guest.

The first control setup lacked the cached complete original index and failed at source admission. The pinned original index was then fetched completely; the retained control result records that setup observation. Full successful report acceptance awaits the original runner result. The original data job has not been cancelled or rerun.
