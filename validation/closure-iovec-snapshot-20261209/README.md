# Full-scope check after native vector integration

The actual `make full-acceptance` command returns **2 / HOLD**. This is the
expected unfinished full Linux result; partial native vector qualification does
not promote full-scope obligations.

The frozen candidate inventory has **1496 files**, with SHA-256
`2f14fe359e665f92eae8fcba8c6e94018c7ecf328ea79f66ca053ad4057bf600`. The source inventory and evidence diagnostics contain no
structural, missing-file or hash problems. The complete inventory is retained
in `candidate-sources.json`. This mechanical binding is not an independent
whole-candidate qualification receipt.

All **17 gates**, **347 source-family obligations** and **422 complete syscall
obligations** remain pending. The syscall ledger has **20 IN_PROGRESS** and
**402 NOT_IMPLEMENTED** rows. These counts are not a completion
percentage. The target inventory contains **311 HIA sources** and
**40 non-HIA target sources**; the exact assembly/glue paths are
listed in `report.json`.

The source base commit is recorded separately from the candidate digest because
this check runs before the integration commit is made. Adding this excluded
validation directory does not change the source digest. Original stdout, stderr,
exit status and report hashes are retained. New host/guest archives establish
only their explicitly bounded execution scopes. Remote CI success is not
claimed, and `full_rewrite_complete` remains false.
