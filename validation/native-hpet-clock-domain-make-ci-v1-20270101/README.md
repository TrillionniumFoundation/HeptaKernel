# Ordinary HPET clock-domain Make/CI integration evidence

The three-file patch adds tools/hpet_clock_domain_v1.mk, includes it from
tools/task_accounting_values_v1.mk, and adds one step to the existing
.github/workflows/native-task-accounting-values-v1.yml. The step uses the
already restored Core and disjoint compilers. Existing target prerequisites
are unchanged. Six new component paths are added to workflow triggers;
the existing converter and its contracts already have trigger coverage.

The exact patch was checked and applied only in the isolated make-fixture.
Its 350 original Make inputs were copied from root at observed commit
51521faa3231f3383584d687936e9ae787cc3530. Original paths and bytes/mode/SHA256
are recorded in patch-receipt.json. Root and the seven frozen component
files were not modified.

Actual verification passed with exit 0 in 7.533216971 seconds:

- Three new Make dry-runs match the intended argument arrays exactly.
- All 20 existing accounting/identity/CPU/converter target expansions are
  byte-identical across 40 before/after dry-runs.
- PyYAML loads the workflow. Removing the one new step and six paths exactly
  recovers the prior parsed workflow.
- The new CI shell block passes bash -n.
- Both Make saved-reader targets pass against the existing 277-call report.
- All 11 saved-record inconsistencies are rejected, with zero target calls
  or target-library loads.
- Both missing-report saved targets exit 2 with FileNotFoundError, creating
  no output and triggering no compilation fallback.
- A fresh AST read confirms the saved-mode ctypes.CDLL refusal guard.
- All seven frozen sources, four original validation files, and original
  preflight/native/saved directories retain their exact bytes and modes.

The 48 actual verification commands have complete stdout, stderr and exit
receipts under checks/. Both git apply commands also have receipts.
verify-command.json, verify-receipt.json and verification-terminal.json
record the actual top-level verification. The durable process was
desktop/1a2d1dc02c7-5600-11ac, terminal exit 0.

The fixture's three source-directory symlinks are described in
external-references.json. This archive never follows those symlinks or
duplicates the source repository or previously delivered native archive.
delivery-whitelist.json identifies that separately delivered native archive.

The saved native report remains bound to the original absolute source and
tool paths. This integration check makes zero new native target calls and
zero guests. Execution of the patched hosted GitHub workflow is not claimed.
