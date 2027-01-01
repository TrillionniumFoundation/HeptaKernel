# CPU accounting publication Make/CI integration evidence

The three-file patch adds tools/task_cpu_accounting_publish_v1.mk, includes
it from tools/task_accounting_values_v1.mk, and adds one step to the existing
.github/workflows/native-task-accounting-values-v1.yml. It uses the already
restored Core and disjoint compilers. Existing target prerequisites are
unchanged. Six new component paths are added to workflow triggers; the
existing CPU intervals and accounting owners already have trigger coverage.

The exact patch was checked and applied only in the isolated make-fixture.
Its 351 original Make inputs were copied from root at observed commit
f3b5b42753661183a7b37c3835bf490f8df50c4d. Original paths and bytes/mode/SHA256
are recorded in patch-receipt.json. Root and the seven frozen component
files were not modified.

Actual verification passed with exit 0 in 15.705206724 seconds:

- Three new Make dry-runs match the intended argument arrays exactly.
- All 23 existing accounting/identity/CPU/converter/clock-domain target
  expansions are byte-identical across 46 before/after dry-runs.
- PyYAML loads the workflow. Removing the one new step and six paths exactly
  recovers the prior parsed workflow.
- The new CI shell block passes bash -n.
- Both Make saved-reader targets pass against the existing 247-call report.
- All 12 saved-record inconsistencies are rejected, with zero target calls
  or target-library loads.
- Both missing-report saved targets exit 2 with FileNotFoundError, creating
  no output and triggering no compilation fallback.
- A fresh AST read confirms the saved-mode ctypes.CDLL refusal guard.
- All seven frozen sources, four original validation files, and original
  preflight/native/saved/delivery directories retain their bytes and modes.

The 54 actual verification commands have complete stdout, stderr and exit
receipts under checks/. Both git apply commands also have receipts.
verify-command.json, verify-receipt.json and verification-terminal.json
record the actual top-level verification. The durable process was
desktop/1a2d2107855-5600-13f8, terminal exit 0. The archive construction
program and its exact command are also retained.

The fixture's three source-directory symlinks are described in
external-references.json. This archive never follows those symlinks or
duplicates the source repository or previously delivered native archive.
delivery-whitelist.json identifies that separately delivered native archive.

The saved native report remains bound to the original absolute source and
tool paths. This integration check makes zero new native target calls and
zero guests. Execution of the patched hosted GitHub workflow is not claimed.

Archive attempt r1 stopped with a Python SyntaxError before the archive body
ran: replacement-string handling expanded an embedded dollar/apostrophe in
the stored verifier source. Its exact file, invocation, terminal receipt,
stdout and full 20,219-byte stderr are retained under failed-archive-r1/.
Archive attempt r2 fixes only that packaging insertion. The native campaign
and the 54 passing verification commands were not repeated.
